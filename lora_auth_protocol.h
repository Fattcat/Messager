#ifndef LORA_AUTH_PROTOCOL_H
#define LORA_AUTH_PROTOCOL_H

#include <Arduino.h>
#include <Preferences.h>
#include "mbedtls/md.h"
#include "mbedtls/aes.h"

// ============================================================================
// KONFIGURÁCIA KĽÚČOV (PRED NASADENÍM ZMEŇTE NA VLASTNÉ SILNÉ NÁHODNÉ KĽÚČE)
// ============================================================================

// Presne 16 bajtov (128 bitov) pre AES-128-CTR šifrovanie obsahu správ proti sniffovaniu.
static const uint8_t AES128_MSG_KEY[16] = {
  0x4A, 0x91, 0x2F, 0x88, 0x13, 0xC5, 0x6E, 0x07,
  0xD2, 0x5B, 0xA4, 0x39, 0x71, 0xE0, 0x8C, 0x19
};

// Tajné kľúče pre jednotlivé osoby / uzly (HMAC-SHA256 podpis proti spoofingu).
// Pridajte ďalšie osoby (napr. "E", "F", "G"...) a dopíšte ich do getAuthKeyForId().
static const uint8_t AUTH_KEY_A[] = "AuthKey_Person_A_ChangeMe_2026!";
static const uint8_t AUTH_KEY_B[] = "AuthKey_Person_B_ChangeMe_2026!";
static const uint8_t AUTH_KEY_C[] = "AuthKey_Person_C_ChangeMe_2026!";
static const uint8_t AUTH_KEY_D[] = "AuthKey_Person_D_ChangeMe_2026!";
static const uint8_t AUTH_KEY_E[] = "AuthKey_Person_E_ChangeMe_2026!";
static const uint8_t AUTH_KEY_F[] = "AuthKey_Person_F_ChangeMe_2026!";
static const uint8_t AUTH_KEY_G[] = "AuthKey_Person_G_ChangeMe_2026!";
static const uint8_t AUTH_KEY_R[] = "AuthKey_Repeater_R_ChangeMe_2026!";

static const size_t MAC_HEX_CHARS = 16; // 64-bitový skrátený HMAC-SHA256 tag

inline const uint8_t* getAuthKeyForId(const String &nodeId, size_t &outLen) {
  if (nodeId == "A") { outLen = sizeof(AUTH_KEY_A) - 1; return AUTH_KEY_A; }
  if (nodeId == "B") { outLen = sizeof(AUTH_KEY_B) - 1; return AUTH_KEY_B; }
  if (nodeId == "C") { outLen = sizeof(AUTH_KEY_C) - 1; return AUTH_KEY_C; }
  if (nodeId == "D") { outLen = sizeof(AUTH_KEY_D) - 1; return AUTH_KEY_D; }
  if (nodeId == "E") { outLen = sizeof(AUTH_KEY_E) - 1; return AUTH_KEY_E; }
  if (nodeId == "F") { outLen = sizeof(AUTH_KEY_F) - 1; return AUTH_KEY_F; }
  if (nodeId == "G") { outLen = sizeof(AUTH_KEY_G) - 1; return AUTH_KEY_G; }
  if (nodeId == "R") { outLen = sizeof(AUTH_KEY_R) - 1; return AUTH_KEY_R; }
  outLen = 0;
  return nullptr;
}

inline bool isValidPersonId(const String &nodeId) {
  size_t len = 0;
  return getAuthKeyForId(nodeId, len) != nullptr && len > 0;
}

inline String bytesToHex(const uint8_t* data, size_t len) {
  String out = "";
  out.reserve(len * 2);
  for (size_t i = 0; i < len; i++) {
    char buf[3];
    snprintf(buf, sizeof(buf), "%02X", data[i]);
    out += buf;
  }
  return out;
}

inline bool hexToBytes(const String &hex, uint8_t* outBuf, size_t maxOutLen, size_t &outLen) {
  if (hex.length() == 0 || (hex.length() % 2) != 0) return false;
  size_t needed = hex.length() / 2;
  if (needed > maxOutLen) return false;

  for (size_t i = 0; i < needed; i++) {
    char hi = hex.charAt(i * 2);
    char lo = hex.charAt(i * 2 + 1);
    auto hexVal = [](char c) -> int {
      if (c >= '0' && c <= '9') return c - '0';
      if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
      if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
      return -1;
    };
    int h = hexVal(hi);
    int l = hexVal(lo);
    if (h < 0 || l < 0) return false;
    outBuf[i] = (uint8_t)((h << 4) | l);
  }
  outLen = needed;
  return true;
}

// Vytvorí 16-bajtový counter/nonce blok pre AES-128-CTR z metadát správy.
inline void buildCtrNonce(const String &from, const String &to, uint32_t msgId, uint32_t seq, uint8_t nonce[16]) {
  memset(nonce, 0, 16);
  for (size_t i = 0; i < 4 && i < from.length(); i++) {
    nonce[i] = (uint8_t)from.charAt(i);
  }
  for (size_t i = 0; i < 4 && i < to.length(); i++) {
    nonce[4 + i] = (uint8_t)to.charAt(i);
  }
  nonce[8]  = (uint8_t)((msgId >> 24) & 0xFF);
  nonce[9]  = (uint8_t)((msgId >> 16) & 0xFF);
  nonce[10] = (uint8_t)((msgId >> 8)  & 0xFF);
  nonce[11] = (uint8_t)(msgId & 0xFF);

  nonce[12] = (uint8_t)((seq >> 24) & 0xFF);
  nonce[13] = (uint8_t)((seq >> 16) & 0xFF);
  nonce[14] = (uint8_t)((seq >> 8)  & 0xFF);
  nonce[15] = (uint8_t)(seq & 0xFF);
}

// Šifruje / dešifruje text pomocou AES-128-CTR (CTR režim je symetrický).
inline String cryptAes128Ctr(const uint8_t* input, size_t len,
                             const String &from, const String &to, uint32_t msgId, uint32_t seq) {
  if (len == 0) return "";

  uint8_t nonce[16];
  buildCtrNonce(from, to, msgId, seq, nonce);

  uint8_t streamBlock[16];
  memset(streamBlock, 0, 16);
  size_t ncOff = 0;

  uint8_t* output = (uint8_t*)malloc(len);
  if (!output) return "";

  mbedtls_aes_context aes;
  mbedtls_aes_init(&aes);
  mbedtls_aes_setkey_enc(&aes, AES128_MSG_KEY, 128);
  mbedtls_aes_crypt_ctr(&aes, len, &ncOff, nonce, streamBlock, input, output);
  mbedtls_aes_free(&aes);

  String result((const char*)output, len);
  free(output);
  return result;
}

inline String encryptPayloadHex(const String &plainText,
                                const String &from, const String &to, uint32_t msgId, uint32_t seq) {
  if (plainText.length() == 0) return "";

  uint8_t nonce[16];
  buildCtrNonce(from, to, msgId, seq, nonce);

  uint8_t streamBlock[16];
  memset(streamBlock, 0, 16);
  size_t ncOff = 0;

  size_t len = plainText.length();
  uint8_t* cipher = (uint8_t*)malloc(len);
  if (!cipher) return "";

  mbedtls_aes_context aes;
  mbedtls_aes_init(&aes);
  mbedtls_aes_setkey_enc(&aes, AES128_MSG_KEY, 128);
  mbedtls_aes_crypt_ctr(&aes, len, &ncOff, nonce, streamBlock,
                        (const uint8_t*)plainText.c_str(), cipher);
  mbedtls_aes_free(&aes);

  String hex = bytesToHex(cipher, len);
  free(cipher);
  return hex;
}

inline bool decryptPayloadHex(const String &cipherHex,
                              const String &from, const String &to, uint32_t msgId, uint32_t seq,
                              String &outPlainText) {
  if (cipherHex.length() == 0) {
    outPlainText = "";
    return true;
  }

  uint8_t cipher[256];
  size_t len = 0;
  if (!hexToBytes(cipherHex, cipher, sizeof(cipher), len)) {
    return false;
  }

  uint8_t nonce[16];
  buildCtrNonce(from, to, msgId, seq, nonce);

  uint8_t streamBlock[16];
  memset(streamBlock, 0, 16);
  size_t ncOff = 0;

  uint8_t* plain = (uint8_t*)malloc(len + 1);
  if (!plain) return false;

  mbedtls_aes_context aes;
  mbedtls_aes_init(&aes);
  mbedtls_aes_setkey_enc(&aes, AES128_MSG_KEY, 128);
  mbedtls_aes_crypt_ctr(&aes, len, &ncOff, nonce, streamBlock, cipher, plain);
  plain[len] = '\0';
  mbedtls_aes_free(&aes);

  outPlainText = String((const char*)plain);
  free(plain);
  return true;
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

  String fullHex = bytesToHex(digest, 32);
  if (hexChars >= fullHex.length()) return fullHex;
  return fullHex.substring(0, hexChars);
}

inline bool constantTimeEquals(const String &a, const String &b) {
  if (a.length() != b.length() || a.length() == 0) return false;
  uint8_t diff = 0;
  for (size_t i = 0; i < a.length(); i++) {
    diff |= (uint8_t)(a.charAt(i) ^ b.charAt(i));
  }
  return diff == 0;
}

inline String signFrameBody(const String &bodyWithoutMac, const String &signerId) {
  size_t keyLen = 0;
  const uint8_t* key = getAuthKeyForId(signerId, keyLen);
  String mac = computeHmacHex(bodyWithoutMac, key, keyLen, MAC_HEX_CHARS);
  return bodyWithoutMac + "|" + mac;
}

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
  const uint8_t* key = getAuthKeyForId(signerId, keyLen);
  if (!key || keyLen == 0) return false;

  String expected = computeHmacHex(outBody, key, keyLen, mac.length());
  expected.toUpperCase();
  return constantTimeEquals(expected, mac);
}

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

  void bumpOnBoot(const char* keyName = "tx_seq", uint32_t margin = 100) {
    uint32_t current = prefs.getUInt(keyName, 0);
    prefs.putUInt(keyName, current + margin);
  }

  bool acceptRxSeq(const String &sender, uint32_t seq) {
    if (seq == 0 || !isValidPersonId(sender)) return false;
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
