#include <Arduino.h>
#include "lora_auth_protocol.h"

// Set to true for Node A (sends to B), false for Node B (sends to A).
static const bool RUN_AS_NODE_A = true;

static const char* MY_ID   = RUN_AS_NODE_A ? "A" : "B";
static const char* PEER_ID = RUN_AS_NODE_A ? "B" : "A";
static const char* REP_ID  = "R";

// Adjust pins if needed for your ESP32 / ESP32-S3 board.
static const int PIN_LORA_RX = 16;
static const int PIN_LORA_TX = 17;
static const int PIN_M0      = 4;
static const int PIN_M1      = 5;
static const int PIN_AUX     = 18;

static const unsigned long DIRECT_ACK_TIMEOUT_MS = 1600;
static const size_t SEEN_MSG_CACHE_SIZE = 64;

HardwareSerial LoRaSerial(2);
SequenceStore seqStore;

uint32_t nextMsgId = 1;
uint32_t seenMsgIds[SEEN_MSG_CACHE_SIZE] = {0};
size_t seenMsgIdx = 0;

String usbLine = "";
String loraLine = "";

volatile bool waitingDirectAck = false;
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

bool hasSeenMsgId(uint32_t msgId) {
  for (size_t i = 0; i < SEEN_MSG_CACHE_SIZE; i++) {
    if (seenMsgIds[i] == msgId) return true;
  }
  return false;
}

void recordSeenMsgId(uint32_t msgId) {
  seenMsgIds[seenMsgIdx] = msgId;
  seenMsgIdx = (seenMsgIdx + 1) % SEEN_MSG_CACHE_SIZE;
}

void handleIncomingSignedFrame(const String &rawLine) {
  if (rawLine.length() == 0) return;

  // Expected formats:
  // ACK|<from>|<to>|<msgId>|<seq>|<mac>
  // STAT|<msgId>|<to>|<seq>|<status>|<mac>
  // NOTIFY|<msgId>|<to>|<seq>|<message>|<mac>
  // DIR|<msgId>|<from>|<to>|<seq>|<text>|<mac>
  // FWD|<msgId>|<from>|<to>|<seq>|<text>|<mac>

  int p1 = rawLine.indexOf('|');
  if (p1 <= 0) return;
  String kind = rawLine.substring(0, p1);

  if (kind == "ACK") {
    int p2 = rawLine.indexOf('|', p1 + 1);
    int p3 = rawLine.indexOf('|', p2 + 1);
    int p4 = rawLine.indexOf('|', p3 + 1);
    int p5 = rawLine.indexOf('|', p4 + 1);
    if (p2 < 0 || p3 < 0 || p4 < 0 || p5 < 0) return;

    String from = rawLine.substring(p1 + 1, p2);
    String to   = rawLine.substring(p2 + 1, p3);
    uint32_t msgId = (uint32_t)rawLine.substring(p3 + 1, p4).toInt();
    uint32_t seq   = (uint32_t)rawLine.substring(p4 + 1, p5).toInt();

    if (to != MY_ID) return;

    String body;
    if (!verifySignedLine(rawLine, from, body)) {
      Serial.println("[SEC] Dropped ACK with invalid HMAC.");
      return;
    }
    if (!seqStore.acceptRxSeq(from, seq)) {
      Serial.println("[SEC] Dropped replayed/stale ACK.");
      return;
    }

    if (from == PEER_ID && waitingDirectAck && msgId == targetDirectAckMsgId) {
      gotDirectAck = true;
    }
    return;
  }

  if (kind == "STAT" || kind == "NOTIFY") {
    int p2 = rawLine.indexOf('|', p1 + 1);
    int p3 = rawLine.indexOf('|', p2 + 1);
    int p4 = rawLine.indexOf('|', p3 + 1);
    int p5 = rawLine.indexOf('|', p4 + 1);
    if (p2 < 0 || p3 < 0 || p4 < 0 || p5 < 0) return;

    uint32_t msgId = (uint32_t)rawLine.substring(p1 + 1, p2).toInt();
    String to      = rawLine.substring(p2 + 1, p3);
    uint32_t seq   = (uint32_t)rawLine.substring(p3 + 1, p4).toInt();
    String info    = rawLine.substring(p4 + 1, p5);

    if (to != MY_ID) return;

    String body;
    if (!verifySignedLine(rawLine, REP_ID, body)) {
      Serial.println("[SEC] Dropped repeater frame with invalid HMAC.");
      return;
    }
    if (!seqStore.acceptRxSeq(REP_ID, seq)) {
      Serial.println("[SEC] Dropped replayed/stale repeater frame.");
      return;
    }

    if (kind == "STAT") {
      Serial.print("[REPEATER STAT | id=");
      Serial.print(msgId);
      Serial.print("] ");
      Serial.println(info);
    } else {
      Serial.print("[REPEATER NOTIFY | id=");
      Serial.print(msgId);
      Serial.print("] ");
      Serial.println(info);
    }
    return;
  }

  if (kind == "DIR" || kind == "FWD") {
    int p2 = rawLine.indexOf('|', p1 + 1);
    int p3 = rawLine.indexOf('|', p2 + 1);
    int p4 = rawLine.indexOf('|', p3 + 1);
    int p5 = rawLine.indexOf('|', p4 + 1);
    int p6 = rawLine.indexOf('|', p5 + 1);
    if (p2 < 0 || p3 < 0 || p4 < 0 || p5 < 0 || p6 < 0) return;

    uint32_t msgId = (uint32_t)rawLine.substring(p1 + 1, p2).toInt();
    String from    = rawLine.substring(p2 + 1, p3);
    String to      = rawLine.substring(p3 + 1, p4);
    uint32_t seq   = (uint32_t)rawLine.substring(p4 + 1, p5).toInt();
    String text    = rawLine.substring(p5 + 1, p6);

    if (to != MY_ID || msgId == 0) return;

    String body;
    if (!verifySignedLine(rawLine, from, body)) {
      Serial.print("[SEC] Dropped spoofed/tampered ");
      Serial.print(kind);
      Serial.print(" claiming from=");
      Serial.println(from);
      return;
    }
    if (!seqStore.acceptRxSeq(from, seq)) {
      Serial.print("[SEC] Dropped replayed/stale ");
      Serial.print(kind);
      Serial.print(" from=");
      Serial.println(from);
      return;
    }

    if (!hasSeenMsgId(msgId)) {
      recordSeenMsgId(msgId);
      Serial.print("[RX ");
      Serial.print(kind);
      Serial.print(" from ");
      Serial.print(from);
      Serial.print(" | id=");
      Serial.print(msgId);
      Serial.print("] ");
      Serial.println(text);
    }

    // Send signed ACK back to sender ("from").
    // When kind == "FWD", the repeater is listening for ACK from MY_ID to sender.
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
    } else if (loraLine.length() < 250) {
      loraLine += c;
    } else {
      loraLine = ""; // discard oversized malformed line
    }
  }
}

void sendMessageSmart(const String &text) {
  uint32_t msgId = nextMsgId++;
  uint32_t dirSeq = seqStore.nextTxSeq("tx_seq");

  waitingDirectAck = true;
  targetDirectAckMsgId = msgId;
  gotDirectAck = false;

  // Step 1: Try direct transmission to peer without repeater.
  String dirBody = "DIR|" + String(msgId) + "|" + String(MY_ID) + "|" + String(PEER_ID) + "|" + String(dirSeq) + "|" + text;
  sendSignedLoRaLine(dirBody, MY_ID);

  unsigned long start = millis();
  while (millis() - start < DIRECT_ACK_TIMEOUT_MS) {
    pumpLoRaInput();
    if (gotDirectAck) break;
    delay(5);
  }

  waitingDirectAck = false;
  targetDirectAckMsgId = 0;

  if (gotDirectAck) {
    Serial.print("[DIRECT OK | id=");
    Serial.print(msgId);
    Serial.println("] Delivered directly without repeater.");
    return;
  }

  // Step 2: Direct ACK not received -> request store-and-forward via repeater.
  uint32_t viaSeq = seqStore.nextTxSeq("tx_seq");
  String viaBody = "VIA_R|" + String(msgId) + "|" + String(MY_ID) + "|" + String(PEER_ID) + "|" + String(viaSeq) + "|" + text;
  sendSignedLoRaLine(viaBody, MY_ID);

  Serial.print("[DIRECT TIMEOUT | id=");
  Serial.print(msgId);
  Serial.println("] Sent via repeater (VIA_R).");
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

  Serial.print("Node ");
  Serial.print(MY_ID);
  Serial.print(" ready (peer=");
  Serial.print(PEER_ID);
  Serial.println("). Type a message and press Enter:");
}

void loop() {
  pumpLoRaInput();

  while (Serial.available() > 0) {
    char c = (char)Serial.read();
    if (c == '\r') continue;
    if (c == '\n') {
      usbLine.trim();
      if (usbLine.length() > 0) {
        sendMessageSmart(usbLine);
      }
      usbLine = "";
    } else if (usbLine.length() < 180) {
      usbLine += c;
    }
  }
}
