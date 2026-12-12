#ifndef LORA_AUTH_PROTOCOL_H
#define LORA_AUTH_PROTOCOL_H

#include <Arduino.h>
#include <Preferences.h>
#include "mbedtls/md.h"

// Replace these keys with strong random secrets before real-world use.
// Using separate keys per identity prevents a single node key from signing as another ID.
static const uint8_t KEY_NODE_A[] = "ChangeThisSecretKeyForNodeA_2026!";
static const uint8_t KEY_NODE_B[] = "ChangeThisSecretKeyForNodeB_2026!";
static const uint8_t KEY_REP_R[]  = "ChangeThisSecretKeyForRepR_2026!";

static const size_t MAC_HEX_CHARS = 16; // 64-bit truncated HMAC-SHA256 tag

inline const uint8_t* getKeyForSender(const String &sender, size_t &outLen) {
  if (sender == "A") {
    outLen = sizeof(KEY_NODE_A) - 1;
    return KEY_NODE_A;
  }
  if (sender == "B") {
    outLen = sizeof(KEY_NODE_B) - 1;
    return KEY_NODE_B;
  }
  if (sender == "R") {
    outLen = sizeof(KEY_REP_R) - 1;
    return KEY_REP_R;
  }
  outLen = 0;
  return nullptr;
}

inline String computeHmacHex(const String &payload, const uint8_t* key, size_t keyLen, size_t hexChars = MAC_HEX_CHARS) {
  if (!key || keyLen == 0) return "";

  uint8_t digest[32];
  mbedtls_md_context_t ctx;
  mbedtls_md_init(&ctx);
  const mbedtls_md_info_t* info = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
  mbedtls_md_setup(&ctx, info, 1);
  mbedtls_md_hmac_starts(&ctx, key, keyLen);
  mbedtls_md_hmac_update(&ctx, (const unsigned char*)payload.c_str(), payload.length());
  mbedtls_md_hmac_finish(&ctx, digest);
  mbedtls_md_free(&ctx);

  size_t byteCount = (hexChars + 1) / 2;
  if (byteCount > 32) byteCount = 32;

  String out = "";
  out.reserve(byteCount * 2);
  for (size_t i = 0; i < byteCount; i++) {
    char buf[3];
    snprintf(buf, sizeof(buf), "%02X", digest[i]);
    out += buf;
  }
  if (out.length() > hexChars) {
    out = out.substring(0, hexChars);
  }
  return out;
}

inline bool constantTimeEquals(const String &a, const String &b) {
  if (a.length() != b.length() || a.length() == 0) return false;
  uint8_t diff = 0;
  for (size_t i = 0; i < a.length(); i++) {
    diff |= (uint8_t)(a.charAt(i) ^ b.charAt(i));
  }
  return diff == 0;
}

// Signs an unsigned frame string (without trailing '|MAC') using the sender's key.
inline String signFrameBody(const String &bodyWithoutMac, const String &signerId) {
  size_t keyLen = 0;
  const uint8_t* key = getKeyForSender(signerId, keyLen);
  String mac = computeHmacHex(bodyWithoutMac, key, keyLen, MAC_HEX_CHARS);
  return bodyWithoutMac + "|" + mac;
}

// Splits a full line "BODY|MAC" into bodyWithoutMac and macHex.
inline bool splitSignedLine(const String &line, String &outBody, String &outMac) {
  int lastPipe = line.lastIndexOf('|');
  if (lastPipe <= 0 || lastPipe >= (int)line.length() - 1) return false;
  outBody = line.substring(0, lastPipe);
  outMac = line.substring(lastPipe + 1);
  outMac.trim();
  outMac.toUpperCase();
  return outMac.length() == MAC_HEX_CHARS;
}

inline bool verifySignedLine(const String &line, const String &signerId, String &outBody) {
  String mac;
  if (!splitSignedLine(line, outBody, mac)) return false;

  size_t keyLen = 0;
  const uint8_t* key = getKeyForSender(signerId, keyLen);
  if (!key || keyLen == 0) return false;

  String expected = computeHmacHex(outBody, key, keyLen, mac.length());
  expected.toUpperCase();
  return constantTimeEquals(expected, mac);
}

// Persistent monotonic sequence counter stored in NVS so reboots do not trigger replay rejection.
class SequenceStore {
public:
  void begin(const char* ns) {
    prefs.begin(ns, false);
  }

  uint32_t nextTxSeq(const char* keyName = "tx_seq") {
    uint32_t current = prefs.getUInt(keyName, 0);
    uint32_t nextVal = current + 1;
    prefs.putUInt(keyName, nextVal);
    return nextVal;
  }

  // Jumps forward on boot by a safety margin so any pre-reboot unacked sequence numbers are skipped.
  void bumpOnBoot(const char* keyName = "tx_seq", uint32_t margin = 100) {
    uint32_t current = prefs.getUInt(keyName, 0);
    prefs.putUInt(keyName, current + margin);
  }

  bool acceptRxSeq(const String &sender, uint32_t seq) {
    if (seq == 0) return false;
    String k = "rx_" + sender;
    uint32_t last = prefs.getUInt(k.c_str(), 0);
    if (seq <= last) {
      return false;
    }
    prefs.putUInt(k.c_str(), seq);
    return true;
  }

private:
  Preferences prefs;
};

#endif
