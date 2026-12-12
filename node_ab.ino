#include <Arduino.h>
#include "lora_auth_protocol.h"

// Identifikátor tejto osoby / zariadenia (napr. "C", "G", "A", "B"...)
static const char* MY_ID           = "C";
// Predvolený cieľový príjemca (napr. "G")
static const char* DEFAULT_PEER_ID = "G";
static const char* REP_ID          = "R";

// Piny pre E220-900T22D (upravte podľa dosky ESP32 / ESP32-S3)
static const int PIN_LORA_RX = 16;
static const int PIN_LORA_TX = 17;
static const int PIN_M0      = 4;
static const int PIN_M1      = 5;
static const int PIN_AUX     = 18;

static const unsigned long DIRECT_ACK_TIMEOUT_MS = 1600;
static const size_t SEEN_MSG_CACHE_SIZE = 128;

struct SeenMessageKey {
  String from = "";
  uint32_t msgId = 0;
};

HardwareSerial LoRaSerial(2);
SequenceStore seqStore;

String currentPeerId = DEFAULT_PEER_ID;
uint32_t nextMsgId = 1;
SeenMessageKey seenCache[SEEN_MSG_CACHE_SIZE];
size_t seenCacheIdx = 0;

String usbLine = "";
String loraLine = "";

volatile bool waitingDirectAck = false;
String targetDirectAckFrom = "";
uint32_t targetDirectAckMsgId = 0;
volatile bool gotDirectAck = false;

void waitAuxReady(unsigned long maxWaitMs = 5000) {
  unsigned long start = millis();
  while (digitalRead(PIN_AUX) == LOW && (millis() - start < maxWaitMs)) {
    delay(1);
  }
}

void setNormalMode() {
  digitalWrite(PIN_M0, LOW);
  digitalWrite(PIN_M1, LOW);
  delay(25);
  waitAuxReady();
}

void sendSignedLoRaLine(const String &unsignedBody, const String &signerId) {
  String signedFrame = signFrameBody(unsignedBody, signerId);
  waitAuxReady();
  LoRaSerial.print(signedFrame);
  LoRaSerial.print('\n');
  LoRaSerial.flush();
}

bool hasSeenMessage(const String &from, uint32_t msgId) {
  for (size_t i = 0; i < SEEN_MSG_CACHE_SIZE; i++) {
    if (seenCache[i].msgId == msgId && seenCache[i].from == from) {
      return true;
    }
  }
  return false;
}

void recordSeenMessage(const String &from, uint32_t msgId) {
  seenCache[seenCacheIdx].from = from;
  seenCache[seenCacheIdx].msgId = msgId;
  seenCacheIdx = (seenCacheIdx + 1) % SEEN_MSG_CACHE_SIZE;
}

void handleIncomingSignedFrame(const String &rawLine) {
  if (rawLine.length() == 0) return;

  int p1 = rawLine.indexOf('|');
  if (p1 <= 0) return;
  String kind = rawLine.substring(0, p1);

  if (kind == "ACK") {
    // ACK|<from>|<to>|<msgId>|<seq>|<mac>
    int p2 = rawLine.indexOf('|', p1 + 1);
    int p3 = rawLine.indexOf('|', p2 + 1);
    int p4 = rawLine.indexOf('|', p3 + 1);
    int p5 = rawLine.indexOf('|', p4 + 1);
    if (p2 < 0 || p3 < 0 || p4 < 0 || p5 < 0) return;

    String from    = rawLine.substring(p1 + 1, p2);
    String to      = rawLine.substring(p2 + 1, p3);
    uint32_t msgId = (uint32_t)rawLine.substring(p3 + 1, p4).toInt();
    uint32_t seq   = (uint32_t)rawLine.substring(p4 + 1, p5).toInt();

    if (to != MY_ID) return;

    String body;
    if (!verifySignedLine(rawLine, from, body)) {
      Serial.println("[SEC] Zahodeny ACK s neplatnym HMAC.");
      return;
    }
    if (!seqStore.acceptRxSeq(from, seq)) {
      Serial.println("[SEC] Zahodeny opakovany/stary ACK.");
      return;
    }

    if (waitingDirectAck && from == targetDirectAckFrom && msgId == targetDirectAckMsgId) {
      gotDirectAck = true;
    }
    return;
  }

  if (kind == "STAT" || kind == "NOTIFY") {
    // STAT|<msgId>|<to>|<seq>|<cipherHex>|<mac>
    // NOTIFY|<msgId>|<to>|<seq>|<cipherHex>|<mac>
    int p2 = rawLine.indexOf('|', p1 + 1);
    int p3 = rawLine.indexOf('|', p2 + 1);
    int p4 = rawLine.indexOf('|', p3 + 1);
    int p5 = rawLine.indexOf('|', p4 + 1);
    if (p2 < 0 || p3 < 0 || p4 < 0 || p5 < 0) return;

    uint32_t msgId    = (uint32_t)rawLine.substring(p1 + 1, p2).toInt();
    String to         = rawLine.substring(p2 + 1, p3);
    uint32_t seq      = (uint32_t)rawLine.substring(p3 + 1, p4).toInt();
    String cipherHex  = rawLine.substring(p4 + 1, p5);

    if (to != MY_ID) return;

    String body;
    if (!verifySignedLine(rawLine, REP_ID, body)) {
      Serial.println("[SEC] Zahodena sprava z repeatera s neplatnym HMAC.");
      return;
    }
    if (!seqStore.acceptRxSeq(REP_ID, seq)) {
      Serial.println("[SEC] Zahodena opakovana/stara sprava z repeatera.");
      return;
    }

    String plainInfo = "";
    if (!decryptPayloadHex(cipherHex, REP_ID, to, msgId, seq, plainInfo)) {
      Serial.println("[SEC] Nepodarilo sa desifrovat spravu z repeatera.");
      return;
    }

    if (kind == "STAT") {
      Serial.print("[REPEATER STAV | id=");
      Serial.print(msgId);
      Serial.print("] ");
      Serial.println(plainInfo);
    } else {
      Serial.print("[REPEATER UPOZORNENIE | id=");
      Serial.print(msgId);
      Serial.print("] ");
      Serial.println(plainInfo);
    }
    return;
  }

  if (kind == "DIR" || kind == "FWD") {
    // DIR|<msgId>|<from>|<to>|<seq>|<cipherHex>|<mac>
    // FWD|<msgId>|<from>|<to>|<seq>|<cipherHex>|<mac>
    int p2 = rawLine.indexOf('|', p1 + 1);
    int p3 = rawLine.indexOf('|', p2 + 1);
    int p4 = rawLine.indexOf('|', p3 + 1);
    int p5 = rawLine.indexOf('|', p4 + 1);
    int p6 = rawLine.indexOf('|', p5 + 1);
    if (p2 < 0 || p3 < 0 || p4 < 0 || p5 < 0 || p6 < 0) return;

    uint32_t msgId   = (uint32_t)rawLine.substring(p1 + 1, p2).toInt();
    String from      = rawLine.substring(p2 + 1, p3);
    String to        = rawLine.substring(p3 + 1, p4);
    uint32_t seq     = (uint32_t)rawLine.substring(p4 + 1, p5).toInt();
    String cipherHex = rawLine.substring(p5 + 1, p6);

    // Prijímame len pakety určené presne pre náš identifikátor osoby (MY_ID)
    if (to != MY_ID || msgId == 0 || from == MY_ID || !isValidPersonId(from)) return;

    String body;
    if (!verifySignedLine(rawLine, from, body)) {
      Serial.print("[SEC] Zahodeny paket ");
      Serial.print(kind);
      Serial.print(" s neplatnym HMAC od ");
      Serial.println(from);
      return;
    }
    if (!seqStore.acceptRxSeq(from, seq)) {
      Serial.print("[SEC] Zahodeny opakovany/stary paket ");
      Serial.print(kind);
      Serial.print(" od ");
      Serial.println(from);
      return;
    }

    String plainText = "";
    if (!decryptPayloadHex(cipherHex, from, to, msgId, seq, plainText)) {
      Serial.println("[SEC] Chyba desifrovania spravy.");
      return;
    }

    if (!hasSeenMessage(from, msgId)) {
      recordSeenMessage(from, msgId);
      Serial.print("[PRIJATE ");
      Serial.print(kind);
      Serial.print(" od ");
      Serial.print(from);
      Serial.print(" -> ");
      Serial.print(to);
      Serial.print(" | id=");
      Serial.print(msgId);
      Serial.print("] ");
      Serial.println(plainText);
    }

    // Odpoveď ACK odosielateľovi (alebo repeateru pri FWD)
    delay(30);
    uint32_t ackSeq = seqStore.nextTxSeq("tx_seq");
    String ackBody = "ACK|" + String(MY_ID) + "|" + from + "|" + String(msgId) + "|" + String(ackSeq);
    sendSignedLoRaLine(ackBody, MY_ID);
  }
}

void pumpLoRaInput() {
  while (LoRaSerial.available() > 0) {
    char c = (char)LoRaSerial.read();
    if (c == '\r') continue;
    if (c == '\n') {
      loraLine.trim();
      if (loraLine.length() > 0) {
        handleIncomingSignedFrame(loraLine);
      }
      loraLine = "";
    } else if (loraLine.length() < 360) {
      loraLine += c;
    } else {
      loraLine = "";
    }
  }
}

void sendMessageToPeer(const String &peerId, const String &plainText) {
  if (!isValidPersonId(peerId) || peerId == REP_ID || peerId == MY_ID) {
    Serial.print("[CHYBA] Neplatny identifikator prijemcu: ");
    Serial.println(peerId);
    return;
  }

  uint32_t msgId = nextMsgId++;
  uint32_t dirSeq = seqStore.nextTxSeq("tx_seq");
  String cipherHex = encryptPayloadHex(plainText, String(MY_ID), peerId, msgId, dirSeq);
  if (cipherHex.length() == 0 && plainText.length() > 0) {
    Serial.println("[CHYBA] Nepodarilo sa zasifrovat spravu.");
    return;
  }

  waitingDirectAck = true;
  targetDirectAckFrom = peerId;
  targetDirectAckMsgId = msgId;
  gotDirectAck = false;

  // 1. Najprv skúsiť priamo (ak je príjemca v dosahu, repeater sa nepoužije)
  String dirBody = "DIR|" + String(msgId) + "|" + String(MY_ID) + "|" + peerId + "|" +
                   String(dirSeq) + "|" + cipherHex;
  sendSignedLoRaLine(dirBody, MY_ID);

  unsigned long start = millis();
  while (millis() - start < DIRECT_ACK_TIMEOUT_MS) {
    pumpLoRaInput();
    if (gotDirectAck) break;
    delay(5);
  }

  waitingDirectAck = false;
  targetDirectAckFrom = "";
  targetDirectAckMsgId = 0;

  if (gotDirectAck) {
    Serial.print("[PRIAME OK -> ");
    Serial.print(peerId);
    Serial.print(" | id=");
    Serial.print(msgId);
    Serial.println("] Dorucene priamo bez repeatera.");
    return;
  }

  // 2. Priame ACK neprišlo -> požiadať repeater o uloženie a doručenie
  uint32_t viaSeq = seqStore.nextTxSeq("tx_seq");
  String viaCipherHex = encryptPayloadHex(plainText, String(MY_ID), peerId, msgId, viaSeq);
  String viaBody = "VIA_R|" + String(msgId) + "|" + String(MY_ID) + "|" + peerId + "|" +
                   String(viaSeq) + "|" + viaCipherHex;
  sendSignedLoRaLine(viaBody, MY_ID);

  Serial.print("[MIMO PRIAMEHO DOSAHU -> ");
  Serial.print(peerId);
  Serial.print(" | id=");
  Serial.print(msgId);
  Serial.println("] Odoslane repeateru (VIA_R).");
}

void handleSerialCommand(String cmd) {
  cmd.trim();
  if (cmd.length() == 0) return;

  if (cmd == "/peer") {
    Serial.print("[INFO] Ja som=");
    Serial.print(MY_ID);
    Serial.print(", nastaveny prijemca=");
    Serial.println(currentPeerId);
    return;
  }

  if (cmd.startsWith("/to ")) {
    String newPeer = cmd.substring(4);
    newPeer.trim();
    newPeer.toUpperCase();
    if (isValidPersonId(newPeer) && newPeer != REP_ID && newPeer != MY_ID) {
      currentPeerId = newPeer;
      Serial.print("[INFO] Novy prijemca nastaveny na: ");
      Serial.println(currentPeerId);
    } else {
      Serial.println("[CHYBA] Neplatny prijemca (napr. /to G).");
    }
    return;
  }

  // Jednorazové poslanie konkrétnemu príjemcovi: napr. "G: Ahoj G"
  int colonIdx = cmd.indexOf(':');
  if (colonIdx > 0 && colonIdx <= 4) {
    String maybePeer = cmd.substring(0, colonIdx);
    maybePeer.trim();
    maybePeer.toUpperCase();
    if (isValidPersonId(maybePeer) && maybePeer != REP_ID && maybePeer != MY_ID) {
      String msgText = cmd.substring(colonIdx + 1);
      msgText.trim();
      if (msgText.length() > 0) {
        sendMessageToPeer(maybePeer, msgText);
      }
      return;
    }
  }

  sendMessageToPeer(currentPeerId, cmd);
}

void setup() {
  Serial.begin(115200);
  delay(200);

  pinMode(PIN_M0, OUTPUT);
  pinMode(PIN_M1, OUTPUT);
  pinMode(PIN_AUX, INPUT_PULLUP);

  String ns = String("node_") + MY_ID;
  seqStore.begin(ns.c_str());
  seqStore.bumpOnBoot("tx_seq", 100);

  setNormalMode();
  LoRaSerial.begin(9600, SERIAL_8N1, PIN_LORA_RX, PIN_LORA_TX);

  Serial.print("Identifikator uzla: ");
  Serial.print(MY_ID);
  Serial.print(" | Predvoleny prijemca: ");
  Serial.println(currentPeerId);
  Serial.println("Prikazy: '/to G' (zmeni prijemcu), 'G: sprava' (posle G), alebo len napiste spravu.");
}

void loop() {
  pumpLoRaInput();

  while (Serial.available() > 0) {
    char c = (char)Serial.read();
    if (c == '\r') continue;
    if (c == '\n') {
      handleSerialCommand(usbLine);
      usbLine = "";
    } else if (usbLine.length() < 160) {
      usbLine += c;
    }
  }
}
