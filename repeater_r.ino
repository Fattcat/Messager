#include <Arduino.h>
#include <SPI.h>
#include <SD.h>
#include "lora_auth_protocol.h"

static const char* REP_ID = "R";

// LoRa E220 UART & control pins (adjust if needed for your ESP32 / ESP32-S3 board).
static const int PIN_LORA_RX = 16;
static const int PIN_LORA_TX = 17;
static const int PIN_M0      = 4;
static const int PIN_M1      = 5;
static const int PIN_AUX     = 18;

// SD card SPI CS pin (keep clear of LoRa pins and ESP32 strapping/flash pins).
static const int PIN_SD_CS = 5;
static const char* LOG_FILE_PATH = "/repeater_log.csv";

static const size_t QUEUE_CAPACITY = 20;
static const unsigned long RETRY_INTERVAL_MS = 15000;
static const unsigned long ACK_WAIT_MS       = 2500;

struct QueuedMessage {
  bool active = false;
  bool reportedOutOfRange = false;
  uint8_t attempts = 0;
  uint32_t msgId = 0;
  String from = "";
  String to = "";
  String text = "";
  unsigned long lastAttemptMs = 0;
};

HardwareSerial LoRaSerial(2);
SequenceStore seqStore;
QueuedMessage queue[QUEUE_CAPACITY];

String loraLine = "";
bool sdOk = false;

String sanitizeCsvField(const String &in) {
  String out = in;
  out.replace(";", ",");
  out.replace("\r", " ");
  out.replace("\n", " ");
  return out;
}

void appendCsvLog(const char* event, uint32_t msgId, const String &from, const String &to, const String &detail) {
  String line = String(millis()) + ";" +
                String(event) + ";" +
                String(msgId) + ";" +
                sanitizeCsvField(from) + ";" +
                sanitizeCsvField(to) + ";" +
                sanitizeCsvField(detail);

  Serial.print("[LOG] ");
  Serial.println(line);

  if (!sdOk) return;

  File f = SD.open(LOG_FILE_PATH, FILE_APPEND);
  if (f) {
    f.println(line);
    f.flush();
    f.close();
  } else {
    Serial.println("[SD ERR] Failed to open log file for append.");
  }
}

void initSdCard() {
  if (!SD.begin(PIN_SD_CS)) {
    sdOk = false;
    Serial.println("[SD] SD card not detected or init failed; continuing without SD log.");
    return;
  }
  sdOk = true;
  Serial.println("[SD] SD card initialized.");

  if (!SD.exists(LOG_FILE_PATH)) {
    File f = SD.open(LOG_FILE_PATH, FILE_WRITE);
    if (f) {
      f.println("timestamp_ms;event;msg_id;from;to;detail");
      f.flush();
      f.close();
    }
  }
}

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

void sendSignedLoRa(const String &unsignedBody) {
  String signedFrame = signFrameBody(unsignedBody, REP_ID);
  waitAuxReady();
  LoRaSerial.print(signedFrame);
  LoRaSerial.print('\n');
  LoRaSerial.flush();
}

void sendRepeaterStat(uint32_t msgId, const String &targetNode, const String &statusCode) {
  uint32_t seq = seqStore.nextTxSeq("tx_seq");
  String body = "STAT|" + String(msgId) + "|" + targetNode + "|" + String(seq) + "|" + statusCode;
  sendSignedLoRa(body);
}

void sendRepeaterNotify(uint32_t msgId, const String &targetNode, const String &notifyText) {
  uint32_t seq = seqStore.nextTxSeq("tx_seq");
  String body = "NOTIFY|" + String(msgId) + "|" + targetNode + "|" + String(seq) + "|" + notifyText;
  sendSignedLoRa(body);
}

int findFreeSlot() {
  for (size_t i = 0; i < QUEUE_CAPACITY; i++) {
    if (!queue[i].active) return (int)i;
  }
  return -1;
}

int findSlotByMsgIdAndFrom(uint32_t msgId, const String &from) {
  for (size_t i = 0; i < QUEUE_CAPACITY; i++) {
    if (queue[i].active && queue[i].msgId == msgId && queue[i].from == from) {
      return (int)i;
    }
  }
  return -1;
}

int findSlotByMsgIdAndTo(uint32_t msgId, const String &to) {
  for (size_t i = 0; i < QUEUE_CAPACITY; i++) {
    if (queue[i].active && queue[i].msgId == msgId && queue[i].to == to) {
      return (int)i;
    }
  }
  return -1;
}

void completeDelivery(int slotIdx) {
  QueuedMessage &q = queue[slotIdx];
  String noteText = q.reportedOutOfRange
    ? "Recipient was out of range earlier, but later received the message"
    : "Message delivered to recipient";

  sendRepeaterNotify(q.msgId, q.from, noteText);
  appendCsvLog("DELIVERED_ACK", q.msgId, q.from, q.to, "attempts=" + String(q.attempts) + ";notified=" + q.from);

  q.active = false;
  q.reportedOutOfRange = false;
  q.attempts = 0;
  q.msgId = 0;
  q.from = "";
  q.to = "";
  q.text = "";
}

bool waitForRecipientAck(const String &recipientId, uint32_t expectedMsgId) {
  unsigned long start = millis();
  String buf = "";

  while (millis() - start < ACK_WAIT_MS) {
    while (LoRaSerial.available() > 0) {
      char c = (char)LoRaSerial.read();
      if (c == '\r') continue;
      if (c == '\n') {
        buf.trim();
        if (buf.length() > 0 && buf.startsWith("ACK|")) {
          int p1 = buf.indexOf('|');
          int p2 = buf.indexOf('|', p1 + 1);
          int p3 = buf.indexOf('|', p2 + 1);
          int p4 = buf.indexOf('|', p3 + 1);
          int p5 = buf.indexOf('|', p4 + 1);
          if (p2 >= 0 && p3 >= 0 && p4 >= 0 && p5 >= 0) {
            String ackFrom = buf.substring(p1 + 1, p2);
            String ackTo   = buf.substring(p2 + 1, p3);
            uint32_t ackId = (uint32_t)buf.substring(p3 + 1, p4).toInt();
            uint32_t ackSeq = (uint32_t)buf.substring(p4 + 1, p5).toInt();

            String body;
            if (ackFrom == recipientId && ackId == expectedMsgId &&
                verifySignedLine(buf, ackFrom, body) &&
                seqStore.acceptRxSeq(ackFrom, ackSeq)) {
              return true;
            }
          }
        }
        buf = "";
      } else if (buf.length() < 250) {
        buf += c;
      }
    }
    delay(5);
  }
  return false;
}

void attemptForward(int slotIdx) {
  QueuedMessage &q = queue[slotIdx];
  if (!q.active) return;

  q.attempts++;
  q.lastAttemptMs = millis();

  uint32_t fwdSeq = seqStore.nextTxSeq("tx_seq");
  String fwdBody = "FWD|" + String(q.msgId) + "|" + q.from + "|" + q.to + "|" + String(fwdSeq) + "|" + q.text;
  sendSignedLoRa(fwdBody);

  appendCsvLog("FWD_ATTEMPT", q.msgId, q.from, q.to, "attempt=" + String(q.attempts));

  if (waitForRecipientAck(q.to, q.msgId)) {
    completeDelivery(slotIdx);
  } else {
    if (!q.reportedOutOfRange) {
      q.reportedOutOfRange = true;
      sendRepeaterStat(q.msgId, q.from, "TARGET_OUT_OF_RANGE_QUEUED");
      appendCsvLog("TARGET_OFFLINE", q.msgId, q.from, q.to, "queued_for_retry");
    }
  }
}

void handleRepeaterLine(const String &rawLine) {
  if (rawLine.length() == 0) return;

  int p1 = rawLine.indexOf('|');
  if (p1 <= 0) return;
  String kind = rawLine.substring(0, p1);

  if (kind == "VIA_R") {
    // VIA_R|<msgId>|<from>|<to>|<seq>|<text>|<mac>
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

    if (msgId == 0 || from.length() == 0 || to.length() == 0 || from == to) return;

    String body;
    if (!verifySignedLine(rawLine, from, body)) {
      appendCsvLog("AUTH_FAIL", msgId, from, to, "invalid_hmac_on_VIA_R");
      return;
    }
    if (!seqStore.acceptRxSeq(from, seq)) {
      appendCsvLog("REPLAY_DROP", msgId, from, to, "stale_seq=" + String(seq));
      return;
    }

    appendCsvLog("RX_VIA_R", msgId, from, to, text);

    int slot = findSlotByMsgIdAndFrom(msgId, from);
    if (slot < 0) {
      slot = findFreeSlot();
      if (slot < 0) {
        sendRepeaterStat(msgId, from, "REPEATER_QUEUE_FULL");
        appendCsvLog("QUEUE_FULL", msgId, from, to, "dropped");
        return;
      }
      queue[slot].active = true;
      queue[slot].reportedOutOfRange = false;
      queue[slot].attempts = 0;
      queue[slot].msgId = msgId;
      queue[slot].from = from;
      queue[slot].to = to;
      queue[slot].text = text;
      queue[slot].lastAttemptMs = 0;

      sendRepeaterStat(msgId, from, "STORED_AT_REPEATER");
    }

    attemptForward(slot);
    return;
  }

  if (kind == "ACK") {
    // Handle late ACKs arriving outside waitForRecipientAck().
    int p2 = rawLine.indexOf('|', p1 + 1);
    int p3 = rawLine.indexOf('|', p2 + 1);
    int p4 = rawLine.indexOf('|', p3 + 1);
    int p5 = rawLine.indexOf('|', p4 + 1);
    if (p2 < 0 || p3 < 0 || p4 < 0 || p5 < 0) return;

    String ackFrom = rawLine.substring(p1 + 1, p2);
    uint32_t ackId = (uint32_t)rawLine.substring(p3 + 1, p4).toInt();
    uint32_t ackSeq = (uint32_t)rawLine.substring(p4 + 1, p5).toInt();

    String body;
    if (!verifySignedLine(rawLine, ackFrom, body)) {
      appendCsvLog("AUTH_FAIL", ackId, ackFrom, REP_ID, "invalid_hmac_on_ACK");
      return;
    }
    if (!seqStore.acceptRxSeq(ackFrom, ackSeq)) {
      appendCsvLog("REPLAY_DROP", ackId, ackFrom, REP_ID, "stale_ack_seq=" + String(ackSeq));
      return;
    }

    int slot = findSlotByMsgIdAndTo(ackId, ackFrom);
    if (slot >= 0) {
      completeDelivery(slot);
    }
  }
}

void setup() {
  Serial.begin(115200);
  delay(200);

  pinMode(PIN_M0, OUTPUT);
  pinMode(PIN_M1, OUTPUT);
  pinMode(PIN_AUX, INPUT_PULLUP);

  seqStore.begin("repeater_r");
  seqStore.bumpOnBoot("tx_seq", 100);

  initSdCard();
  setNormalMode();
  LoRaSerial.begin(9600, SERIAL_8N1, PIN_LORA_RX, PIN_LORA_TX);

  appendCsvLog("BOOT", 0, REP_ID, "ALL", "repeater_started");
  Serial.println("Repeater R running.");
}

void loop() {
  while (LoRaSerial.available() > 0) {
    char c = (char)LoRaSerial.read();
    if (c == '\r') continue;
    if (c == '\n') {
      loraLine.trim();
      if (loraLine.length() > 0) {
        handleRepeaterLine(loraLine);
      }
      loraLine = "";
    } else if (loraLine.length() < 250) {
      loraLine += c;
    } else {
      loraLine = "";
    }
  }

  unsigned long now = millis();
  for (size_t i = 0; i < QUEUE_CAPACITY; i++) {
    if (queue[i].active && (now - queue[i].lastAttemptMs >= RETRY_INTERVAL_MS)) {
      attemptForward((int)i);
    }
  }
}
