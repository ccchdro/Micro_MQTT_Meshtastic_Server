// Fix for ESP8266 linker error (_times_r) on newer Arduino cores
extern "C" {
  struct _reent;
  int _times_r(struct _reent *r, void *t) { return -1; }
}

#include <ESP8266WiFi.h>
#include <ESP8266mDNS.h>

#include <cstdio>
#include <cstring>
#include <cctype>
#include <string>

#include "aes_local.h"  // tiny-AES-c (public domain, bundled) - AES-128-ECB credential decryption

// Must remain AFTER standard library headers.
// sMQTTBroker keeps members private/protected; we need direct access to
// _server / clients / internal client fields for this lightweight broker.
#define private public
#define protected public
#include "sMQTTBroker.h"
#undef private
#undef protected

// --- BOARD TARGET ---
// Target: NodeMCU v0.9 (ESP8266 / ESP-12 module, CH340 USB-serial)

// --- ON-BOARD STATUS LED ---
// NodeMCU v0.9 onboard LED: GPIO 16 (D0), active LOW (LOW = ON, HIGH = OFF)
// Note: Some ESP-12/NodeMCU variants use GPIO 2 (D4) for the module LED.
const uint8_t STATUS_LED_PIN = 16; // D0
const bool STATUS_LED_ACTIVE_LOW = true;

// --- FIRMWARE VERSION ---
const char FW_VERSION[] = "1.5";

static inline uint32_t getMaxFreeBlock() {
  return ESP.getMaxFreeBlockSize();
}

unsigned long ledPacketFlashUntil = 0;

void setStatusLed(bool on) {
  digitalWrite(STATUS_LED_PIN, (on ^ STATUS_LED_ACTIVE_LOW) ? HIGH : LOW);
}

void triggerLedPacketFlash() {
  ledPacketFlashUntil = millis() + 25;
}

// --- WIFI CONFIGURATION (Rotate password if shared publicly) ---
// Credentials are stored encrypted (AES-128-ECB, zero-padded to 16 bytes) to avoid plaintext in source/binaries.
// NOTE: The AES key is in firmware too, so this is obfuscation/hardening rather than strong secret protection.
// Decryption uses bundled tiny-AES-c (public domain, aes_local.h/.c in this sketch folder).
static const uint8_t AES_KEY[16] = { 'M','e','s','h','t','a','s','t','i','c','A','E','S','1','6','!' };

static const uint8_t ENC_WIFI_SSID[16]     = { 0x32, 0xC5, 0x12, 0x3C, 0x82, 0x51, 0xA4, 0x3C, 0x96, 0x8B, 0x7F, 0x29, 0x3F, 0x32, 0x94, 0x11 };
static const uint8_t ENC_WIFI_PASSWORD[16] = { 0x73, 0xBC, 0xC9, 0xE0, 0x5A, 0x43, 0x75, 0x94, 0xAA, 0xE0, 0x01, 0x61, 0x4F, 0x9A, 0x05, 0x19 };
static const uint8_t ENC_MQTT_USER[16]     = { 0x0D, 0x40, 0xDA, 0xD8, 0xC9, 0x65, 0xB5, 0x9F, 0xED, 0xC1, 0x14, 0xE4, 0x94, 0x0F, 0x70, 0x1C };
static const uint8_t ENC_MQTT_PASS[16]     = { 0x61, 0xBC, 0x92, 0xBC, 0x6B, 0x59, 0xD5, 0x77, 0x97, 0x1A, 0x14, 0xC6, 0xA1, 0x02, 0x41, 0xCF };
static const uint8_t ENC_TELNET_PASS[16]   = { 0xA9, 0x7D, 0xF7, 0xB1, 0xF1, 0x4F, 0xEC, 0x7F, 0x87, 0x04, 0xEE, 0xE3, 0xFC, 0xDD, 0x84, 0xE9 };

// Decrypted at boot by decryptCredentials() before WiFi/MQTT/Telnet are used.
static char WIFI_SSID[17] = {0};
static char WIFI_PASSWORD[17] = {0};
static char mqttUser[17] = {0};
static char mqttPass[17] = {0};
static char telnetPass[17] = {0};      // Telnet remote console password (set "" to disable)

static void decryptCredential(char* out, size_t outSize, const uint8_t* encryptedBlock) {
  if (outSize < 17) return; // needs room for one 16-byte AES block + null terminator
  memcpy(out, encryptedBlock, 16);
  struct AES_ctx ctx;
  AES_init_ctx(&ctx, AES_KEY);
  AES_ECB_decrypt(&ctx, (uint8_t*)out);  // decrypt in place (AES-128-ECB, single block)
  out[16] = '\0';                        // zero-padding used during encryption => natural C-string terminator
}

static void decryptCredentials() {
  decryptCredential(WIFI_SSID, sizeof(WIFI_SSID), ENC_WIFI_SSID);
  decryptCredential(WIFI_PASSWORD, sizeof(WIFI_PASSWORD), ENC_WIFI_PASSWORD);
  decryptCredential(mqttUser, sizeof(mqttUser), ENC_MQTT_USER);
  decryptCredential(mqttPass, sizeof(mqttPass), ENC_MQTT_PASS);
  decryptCredential(telnetPass, sizeof(telnetPass), ENC_TELNET_PASS);
}

// --- OPTIONAL: STATIC IP (Recommended so nodes don't lose the broker after router reboots) ---
// IPAddress local_IP(192, 168, 1, 200);
// IPAddress gateway(192, 168, 1, 1);
// IPAddress subnet(255, 255, 255, 0);
// IPAddress primaryDNS(192, 168, 1, 1);

// --- MESHTASTIC & STABILITY LIMITS (TUNED FOR 10 CLIENTS) ---
const uint16_t MQTT_PORT = 1883;               // Default MQTT broker port
const uint8_t MAX_MESH_CLIENTS = 10;           // Max active MQTT TCP sockets
const uint32_t AUTO_PURGE_HEAP = 16000;        // Auto-purge retained messages if free heap < 16 KB
const uint32_t AUTO_PURGE_BLOCK = 7000;        // Auto-purge retained messages if max free block < 7 KB
const uint32_t MIN_SAFE_HEAP = 10000;          // Reboot if free heap still drops < 10 KB
const uint32_t MIN_SAFE_BLOCK = 4500;          // Reboot if largest free block still < 4.5 KB
const uint32_t WIFI_DISCONNECT_MAX_MS = 60000; // Reboot if Wi-Fi stays down > 60s
const uint32_t WIFI_RECONNECT_KICK_MS = 15000; // Ask SDK to reconnect if auto-reconnect stalls
const uint32_t SETUP_WIFI_TIMEOUT_MS = 30000;  // Reboot if boot Wi-Fi fails > 30s
const uint32_t HEALTH_CHECK_INTERVAL_MS = 60000; // Periodic health/status log + heap check interval
const uint32_t BURST_THROTTLE_MS = 10000;      // Throttle duplicate mesh rebroadcasts within 10s
const uint8_t BURST_CACHE_SIZE = 16;           // Tracks last 16 interleaved packets
const uint8_t MAX_TRACKED_TOPICS = 48;         // Fixed RAM slots for retained topic tracking
const uint8_t MAX_TOPIC_LEN = 80;              // Max topic string length per slot
const uint32_t STATS_RESET_INTERVAL_MS = 86400000UL; // Auto-reset statistics every 24 hours

// --- MQTT CLIENT CONNECTION TUNING ---
const uint16_t MQTT_CLIENT_TIMEOUT_MS = 15000;  // TCP read/write timeout for cellular/radio jitter (ms on ESP8266)
const uint16_t MQTT_KEEPALIVE_IDLE_S = 30;      // Send TCP keepalive probe after 30s idle
const uint8_t  MQTT_KEEPALIVE_INTVL_S = 10;     // Retry TCP keepalive probe every 10s
const uint8_t  MQTT_KEEPALIVE_CNT = 3;          // Drop socket after 3 failed probes (~60s total)

// --- PER-GATEWAY RATE LIMITER (TOKEN BUCKET) ---
const uint8_t GATEWAY_CACHE_SIZE = 16;         // Tracks up to 16 active gateways in fixed RAM
const uint8_t GATEWAY_BURST_TOKENS = 10;       // Allow 10-packet bursts per gateway
const uint32_t GATEWAY_REFILL_MS = 500;        // Refill 1 token every 0.5s (max 2 sustained packets/sec)

// --- PER-CLIENT WINDOW RATE LIMITER (FIXED WINDOW) ---
const uint8_t CLIENT_RATE_CACHE_SIZE = 16;     // Tracks up to 16 MQTT client sessions in fixed RAM
const uint16_t CLIENT_MAX_PACKETS = 30;        // Max packets allowed per client within CLIENT_WINDOW_MS
const uint32_t CLIENT_WINDOW_MS = 60000;       // Interval window in ms (30 packets per 60 seconds)

// --- AUTH FAILURE LOGGING ---
const uint8_t AUTH_FAIL_LOG_SIZE = 10;           // Keep last 10 MQTT auth failures for Telnet status

bool logTraffic = true;
bool debugVerbose = false;                     // Detailed packet/drop diagnostics (toggle with 'v' in Telnet)
bool debugHexPayload = false;                  // Verbose payload preview: false = ASCII (default), true = HEX (toggle with 'x')
bool gatewayRateLimitEnabled = true;           // Enabled by default (toggle with 'l')
bool clientRateLimitEnabled = true;            // Enabled by default (toggle with 'k')
bool duplicateFilterEnabled = true;             // Enabled by default (toggle with 'd')
bool mqttRunning = false;
bool brokerInitialized = false;
bool mqttRestartPendingAfterWifi = false;       // Restart MQTT listener after Wi-Fi reconnect to clear stale sockets

// --- REMOTE WIFI SERIAL MONITOR (TELNET) ---
const uint16_t TELNET_PORT = 23;
const uint32_t TELNET_AUTH_TIMEOUT_MS = 60000; // Disconnect unauthenticated Telnet clients after 60s
const uint16_t TELNET_WRITE_WAIT_MS = 5;       // Short non-blocking wait so MQTT bursts never stall
WiFiServer telnetServer(TELNET_PORT);
WiFiClient telnetClient;
bool telnetAuthed = false;
unsigned long telnetConnectMs = 0;
char telnetAuthBuf[33] = {0};
uint8_t telnetAuthLen = 0;
bool telnetAuthOverflow = false;
uint32_t telnetDroppedBytes = 0;
uint8_t telnetIacSkipBytes = 0;

class DualLogger : public Print {
public:
  size_t write(uint8_t c) override {
    Serial.write(c);
    if (telnetClient && telnetClient.connected() && telnetAuthed) {
      if (telnetClient.availableForWrite() > 0) {
        telnetClient.write(c);
      } else {
        telnetDroppedBytes++;
      }
    }
    return 1;
  }

  size_t write(const uint8_t *buffer, size_t size) override {
    Serial.write(buffer, size);
    if (telnetClient && telnetClient.connected() && telnetAuthed && size > 0) {
      // Drop whole messages (not partial bytes) to avoid corrupted/interleaved Telnet lines.
      unsigned long startWait = millis();
      while (telnetClient.connected() && (size_t)telnetClient.availableForWrite() < size) {
        if ((unsigned long)(millis() - startWait) >= TELNET_WRITE_WAIT_MS) {
          telnetDroppedBytes += size;
          return size;
        }
        yield();
      }
      if (!telnetClient.connected()) {
        telnetDroppedBytes += size;
        return size;
      }

      size_t written = telnetClient.write(buffer, size);
      if (written < size) {
        // Unexpected short write: count remaining bytes as dropped.
        telnetDroppedBytes += (size - written);
      }
    }
    return size;
  }
};

DualLogger Log;

// Bounded Telnet-only writer (used for interactive Telnet UI responses).
// Unlike DualLogger, this does not mirror to Serial and does not require auth,
// but it uses the same non-blocking/drop behavior to avoid stalling the loop.
class TelnetWriter : public Print {
public:
  size_t write(uint8_t c) override {
    if (!telnetClient || !telnetClient.connected()) return 1;
    if (telnetClient.availableForWrite() > 0) {
      telnetClient.write(c);
    } else {
      telnetDroppedBytes++;
    }
    return 1;
  }

  size_t write(const uint8_t *buffer, size_t size) override {
    if (!telnetClient || !telnetClient.connected() || size == 0) return size;

    // Drop whole messages (not partial bytes) to avoid corrupted/interleaved Telnet lines.
    unsigned long startWait = millis();
    while (telnetClient.connected() && (size_t)telnetClient.availableForWrite() < size) {
      if ((unsigned long)(millis() - startWait) >= TELNET_WRITE_WAIT_MS) {
        telnetDroppedBytes += size;
        return size;
      }
      yield();
    }
    if (!telnetClient.connected()) {
      telnetDroppedBytes += size;
      return size;
    }

    size_t written = telnetClient.write(buffer, size);
    if (written < size) {
      telnetDroppedBytes += (size - written);
    }
    return size;
  }
};

TelnetWriter TelnetOut;

unsigned long lastHeapCheck = 0;
unsigned long lastStatsReset = 0;
unsigned long wifiLostTimestamp = 0;
unsigned long lastWifiReconnectKickMs = 0;
bool wasConnected = false;

void updateStatusLed() {
  unsigned long now = millis();

  // 1. Wi-Fi disconnected: fast double-flash alert
  if (WiFi.status() != WL_CONNECTED) {
    unsigned long phase = now % 1000;
    setStatusLed((phase < 100) || (phase >= 200 && phase < 300));
    return;
  }

  // 2. MQTT Broker manually stopped: solid ON
  if (!mqttRunning) {
    setStatusLed(true);
    return;
  }

  // 3. MQTT packet activity flash
  if ((long)(ledPacketFlashUntil - now) > 0) {
    setStatusLed(true);
    return;
  }

  // 4. Normal running state: brief 100ms heartbeat every 3 seconds
  setStatusLed((now % 3000) < 100);
}

struct BurstEntry {
  uint32_t sig;
  unsigned long timestamp;
  uint32_t hitCount;
  char lastTopic[48];
};

struct GatewayRateEntry {
  uint32_t gatewayHash;
  char gatewayId[12];          // Stores "!xxxxxxxx" in fixed RAM
  uint8_t tokens;
  uint32_t totalCount;         // Total packets seen from this gateway
  uint32_t droppedCount;
  unsigned long lastRefill;
  unsigned long lastSeen;
};

struct ClientRateEntry {
  uint32_t clientHash;
  char clientLabel[24];        // Stores "!xxxxxxxx" (or fallback ClientID/IP) in fixed RAM
  uint16_t packetCount;
  uint32_t totalCount;         // Total packets seen from this client
  uint32_t droppedCount;
  uint16_t connectCount;       // Number of successful MQTT login/connect events for this node
  unsigned long windowStart;
  unsigned long lastSeen;
};

struct AuthFailEntry {
  unsigned long timestamp;
  char user[24];
  char clientId[24];
  char nodeId[12];
  uint8_t ip[4];
  bool used;                   // True when this slot contains a recorded failure
};

class MeshtasticBroker : public sMQTTBroker {
public:
  BurstEntry burstCache[BURST_CACHE_SIZE] = {};
  uint8_t burstCacheIdx = 0;

  GatewayRateEntry rateTable[GATEWAY_CACHE_SIZE] = {};
  ClientRateEntry clientRateTable[CLIENT_RATE_CACHE_SIZE] = {};
  AuthFailEntry authFailLog[AUTH_FAIL_LOG_SIZE] = {};
  uint8_t authFailLogIdx = 0;
  uint32_t authFailCount = 0;
  uint32_t totalPublishCount = 0;
  uint32_t passedPublishCount = 0;
  uint32_t emptyPayloadCount = 0;
  uint32_t droppedRateLimitCount = 0;
  uint32_t droppedClientLimitCount = 0;
  uint32_t droppedDuplicateCount = 0;

  // Fixed-RAM circular topic table (eliminates std::vector/std::string heap fragmentation)
  char seenTopics[MAX_TRACKED_TOPICS][MAX_TOPIC_LEN] = {{0}};
  uint8_t seenTopicCount = 0;
  uint8_t seenTopicWriteIdx = 0;
  bool isPurging = false;

  void resetRateTable() {
    for (uint8_t i = 0; i < GATEWAY_CACHE_SIZE; i++) {
      rateTable[i].gatewayHash = 0;
      rateTable[i].gatewayId[0] = '\0';
      rateTable[i].tokens = 0;
      rateTable[i].totalCount = 0;
      rateTable[i].droppedCount = 0;
      rateTable[i].lastRefill = 0;
      rateTable[i].lastSeen = 0;
    }
  }

  void resetClientRateTable() {
    for (uint8_t i = 0; i < CLIENT_RATE_CACHE_SIZE; i++) {
      clientRateTable[i].clientHash = 0;
      clientRateTable[i].clientLabel[0] = '\0';
      clientRateTable[i].packetCount = 0;
      clientRateTable[i].totalCount = 0;
      clientRateTable[i].droppedCount = 0;
      clientRateTable[i].connectCount = 0;
      clientRateTable[i].windowStart = 0;
      clientRateTable[i].lastSeen = 0;
    }
  }

  void resetAuthFailLog() {
    for (uint8_t i = 0; i < AUTH_FAIL_LOG_SIZE; i++) {
      authFailLog[i].timestamp = 0;
      authFailLog[i].user[0] = '\0';
      authFailLog[i].clientId[0] = '\0';
      authFailLog[i].nodeId[0] = '\0';
      authFailLog[i].ip[0] = 0;
      authFailLog[i].ip[1] = 0;
      authFailLog[i].ip[2] = 0;
      authFailLog[i].ip[3] = 0;
      authFailLog[i].used = false;
    }
    authFailLogIdx = 0;
    authFailCount = 0;
  }

  void recordAuthFailure(const std::string& user, const std::string& clientId, const char* nodeId, const IPAddress& ip) {
    AuthFailEntry& entry = authFailLog[authFailLogIdx];
    entry.timestamp = millis();
    entry.used = true;

    size_t copyLen = user.size();
    if (copyLen >= sizeof(entry.user)) copyLen = sizeof(entry.user) - 1;
    std::memcpy(entry.user, user.data(), copyLen);
    entry.user[copyLen] = '\0';

    copyLen = clientId.size();
    if (copyLen >= sizeof(entry.clientId)) copyLen = sizeof(entry.clientId) - 1;
    std::memcpy(entry.clientId, clientId.data(), copyLen);
    entry.clientId[copyLen] = '\0';

    strncpy(entry.nodeId, (nodeId && nodeId[0]) ? nodeId : "-", sizeof(entry.nodeId) - 1);
    entry.nodeId[sizeof(entry.nodeId) - 1] = '\0';

    entry.ip[0] = ip[0];
    entry.ip[1] = ip[1];
    entry.ip[2] = ip[2];
    entry.ip[3] = ip[3];

    authFailLogIdx = (authFailLogIdx + 1) % AUTH_FAIL_LOG_SIZE;
    authFailCount++;
  }

  void resetStats() {
    for (uint8_t i = 0; i < BURST_CACHE_SIZE; i++) {
      burstCache[i].sig = 0;
      burstCache[i].timestamp = 0;
      burstCache[i].hitCount = 0;
      burstCache[i].lastTopic[0] = '\0';
    }
    burstCacheIdx = 0;

    resetRateTable();
    resetClientRateTable();
    resetAuthFailLog();
    totalPublishCount = 0;
    passedPublishCount = 0;
    emptyPayloadCount = 0;
    droppedRateLimitCount = 0;
    droppedClientLimitCount = 0;
    droppedDuplicateCount = 0;
    telnetDroppedBytes = 0;
    lastStatsReset = millis();
  }

  void trackTopic(const std::string& topic) {
    if (topic.empty() || topic.size() >= MAX_TOPIC_LEN) return;

    for (uint8_t i = 0; i < seenTopicCount; i++) {
      if (strcmp(seenTopics[i], topic.c_str()) == 0) {
        return;
      }
    }

    if (seenTopicCount >= MAX_TRACKED_TOPICS) {
      // Tracking table full: overwrite oldest slot only.
      // Do NOT auto-publish retained clears here; overflow would otherwise delete
      // real retained broker state unexpectedly. Use manual 'p' purge when needed.
      if (debugVerbose) {
        Log.println(F("[DBG] Topic tracking table full; overwriting oldest slot (retained state not auto-cleared)."));
      }
      std::memcpy(seenTopics[seenTopicWriteIdx], topic.data(), topic.size());
      seenTopics[seenTopicWriteIdx][topic.size()] = '\0';
      seenTopicWriteIdx = (seenTopicWriteIdx + 1) % MAX_TRACKED_TOPICS;
    } else {
      std::memcpy(seenTopics[seenTopicCount], topic.data(), topic.size());
      seenTopics[seenTopicCount][topic.size()] = '\0';
      seenTopicCount++;
      if (seenTopicCount == MAX_TRACKED_TOPICS) {
        seenTopicWriteIdx = 0;
      }
    }
  }

  size_t purgeRetainedMessages() {
    uint8_t count = seenTopicCount;
    for (uint8_t i = 0; i < count; i++) {
      if (seenTopics[i][0] != '\0') {
        // Only bypass filtering for the broker's own retained-clear publish.
        // Keep filtering active during update() so real client packets are not whitelisted.
        isPurging = true;
        publish(std::string(seenTopics[i]), "", 0, true);
        isPurging = false;

        seenTopics[i][0] = '\0';
        update();
        yield();
      }
    }
    isPurging = false;
    seenTopicCount = 0;
    seenTopicWriteIdx = 0;
    return count;
  }

  uint32_t hashStringFNV1a(const char* data, size_t len) {
    uint32_t hash = 2166136261u;
    for (size_t i = 0; i < len; i++) {
      hash ^= (uint8_t)data[i];
      hash *= 16777619u;
    }
    return (hash == 0) ? 1 : hash;
  }

  // Case-insensitive hash for node/gateway IDs (Meshtastic hex IDs may vary in case).
  uint32_t hashStringFNV1aNoCase(const char* data, size_t len) {
    uint32_t hash = 2166136261u;
    for (size_t i = 0; i < len; i++) {
      hash ^= (uint8_t)tolower((unsigned char)data[i]);
      hash *= 16777619u;
    }
    return (hash == 0) ? 1 : hash;
  }

  // Extracts validated "!xxxxxxxx" node ID from any string (ClientID or topic)
  bool extractNodeId(const std::string& str, size_t& outStart, size_t& outLen) {
    size_t bangPos = str.find('!');
    while (bangPos != std::string::npos) {
      size_t len = 1;
      while (bangPos + len < str.size() && len < 9 && std::isxdigit((unsigned char)str[bangPos + len])) {
        len++;
      }
      // Valid Meshtastic hex node IDs are 8 hex chars (+ '!' = 9), accept >= 5 for custom short IDs
      if (len >= 5) {
        outStart = bangPos;
        outLen = len;
        return true;
      }
      bangPos = str.find('!', bangPos + 1);
    }
    return false;
  }

  void recordClientConnect(sMQTTClient* client) {
    if (!client) return;

    const std::string& clientId = client->getClientId();
    uint32_t cHash = 0;
    char labelBuf[24] = {0};

    if (!clientId.empty()) {
      size_t nodeStart = 0;
      size_t nodeLen = 0;
      if (extractNodeId(clientId, nodeStart, nodeLen)) {
        cHash = hashStringFNV1aNoCase(clientId.data() + nodeStart, nodeLen);
        std::memcpy(labelBuf, clientId.data() + nodeStart, nodeLen);
        labelBuf[nodeLen] = '\0';
      } else {
        cHash = hashStringFNV1a(clientId.data(), clientId.size());
        size_t copyLen = clientId.size();
        if (copyLen >= sizeof(labelBuf)) {
          size_t offset = clientId.size() - (sizeof(labelBuf) - 1);
          std::memcpy(labelBuf, clientId.data() + offset, sizeof(labelBuf) - 1);
          labelBuf[sizeof(labelBuf) - 1] = '\0';
        } else {
          std::memcpy(labelBuf, clientId.data(), copyLen);
          labelBuf[copyLen] = '\0';
        }
      }
    } else {
      IPAddress ip = client->_client.remoteIP();
      uint32_t ipRaw = ((uint32_t)ip[0] << 24) | ((uint32_t)ip[1] << 16) |
                       ((uint32_t)ip[2] << 8)  | (uint32_t)ip[3];
      cHash = ipRaw;
      if (cHash == 0) cHash = 1;
      snprintf(labelBuf, sizeof(labelBuf), "%u.%u.%u.%u", ip[0], ip[1], ip[2], ip[3]);
    }

    unsigned long now = millis();
    int8_t matchIdx = -1;
    int8_t emptyIdx = -1;
    int8_t oldestIdx = 0;

    for (uint8_t i = 0; i < CLIENT_RATE_CACHE_SIZE; i++) {
      if (clientRateTable[i].clientHash == cHash) {
        matchIdx = i;
        break;
      }
      if (clientRateTable[i].clientHash == 0 && emptyIdx == -1) {
        emptyIdx = i;
      }
      if ((unsigned long)(now - clientRateTable[i].lastSeen) > (unsigned long)(now - clientRateTable[oldestIdx].lastSeen)) {
        oldestIdx = i;
      }
    }

    uint8_t target;
    if (matchIdx != -1) {
      target = (uint8_t)matchIdx;
    } else {
      target = (emptyIdx != -1) ? (uint8_t)emptyIdx : (uint8_t)oldestIdx;
      clientRateTable[target].clientHash = cHash;
      clientRateTable[target].packetCount = 0;
      clientRateTable[target].totalCount = 0;
      clientRateTable[target].droppedCount = 0;
      clientRateTable[target].connectCount = 0;
      clientRateTable[target].windowStart = now;
    }

    std::memcpy(clientRateTable[target].clientLabel, labelBuf, sizeof(clientRateTable[target].clientLabel));
    clientRateTable[target].clientLabel[sizeof(clientRateTable[target].clientLabel) - 1] = '\0';
    clientRateTable[target].lastSeen = now;
    if (clientRateTable[target].connectCount != 0xFFFF) {
      clientRateTable[target].connectCount++;
    }
  }

  uint16_t getClientConnectCount(sMQTTClient* client) {
    if (!client) return 0;

    const std::string& clientId = client->getClientId();
    uint32_t cHash = 0;
    if (!clientId.empty()) {
      size_t nodeStart = 0;
      size_t nodeLen = 0;
      if (extractNodeId(clientId, nodeStart, nodeLen)) {
        cHash = hashStringFNV1aNoCase(clientId.data() + nodeStart, nodeLen);
      } else {
        cHash = hashStringFNV1a(clientId.data(), clientId.size());
      }
    } else {
      IPAddress ip = client->_client.remoteIP();
      uint32_t ipRaw = ((uint32_t)ip[0] << 24) | ((uint32_t)ip[1] << 16) |
                       ((uint32_t)ip[2] << 8)  | (uint32_t)ip[3];
      cHash = ipRaw ? ipRaw : 1;
    }

    for (uint8_t i = 0; i < CLIENT_RATE_CACHE_SIZE; i++) {
      if (clientRateTable[i].clientHash == cHash) {
        return clientRateTable[i].connectCount;
      }
    }
    return 0;
  }

  bool isClientRateLimited(sMQTTClient* client) {
    if (!client) return false;

    const std::string& clientId = client->getClientId();
    uint32_t cHash = 0;
    char labelBuf[24] = {0};

    if (!clientId.empty()) {
      size_t nodeStart = 0;
      size_t nodeLen = 0;
      if (extractNodeId(clientId, nodeStart, nodeLen)) {
        cHash = hashStringFNV1aNoCase(clientId.data() + nodeStart, nodeLen);
        std::memcpy(labelBuf, clientId.data() + nodeStart, nodeLen);
        labelBuf[nodeLen] = '\0';
      } else {
        cHash = hashStringFNV1a(clientId.data(), clientId.size());
        size_t copyLen = clientId.size();
        if (copyLen >= sizeof(labelBuf)) {
          size_t offset = clientId.size() - (sizeof(labelBuf) - 1);
          std::memcpy(labelBuf, clientId.data() + offset, sizeof(labelBuf) - 1);
          labelBuf[sizeof(labelBuf) - 1] = '\0';
        } else {
          std::memcpy(labelBuf, clientId.data(), copyLen);
          labelBuf[copyLen] = '\0';
        }
      }
    } else {
      // No client ID available: fall back to IP (stable across reconnects; port changes).
      IPAddress ip = client->_client.remoteIP();
      uint32_t ipRaw = ((uint32_t)ip[0] << 24) | ((uint32_t)ip[1] << 16) |
                       ((uint32_t)ip[2] << 8)  | (uint32_t)ip[3];
      cHash = ipRaw;
      if (cHash == 0) cHash = 1;
      snprintf(labelBuf, sizeof(labelBuf), "%u.%u.%u.%u", ip[0], ip[1], ip[2], ip[3]);
    }

    unsigned long now = millis();
    int8_t matchIdx = -1;
    int8_t emptyIdx = -1;
    int8_t oldestIdx = 0;

    for (uint8_t i = 0; i < CLIENT_RATE_CACHE_SIZE; i++) {
      if (clientRateTable[i].clientHash == cHash) {
        matchIdx = i;
        break;
      }
      if (clientRateTable[i].clientHash == 0 && emptyIdx == -1) {
        emptyIdx = i;
      }
      if ((unsigned long)(now - clientRateTable[i].lastSeen) > (unsigned long)(now - clientRateTable[oldestIdx].lastSeen)) {
        oldestIdx = i;
      }
    }

    if (matchIdx == -1) {
      uint8_t target = (emptyIdx != -1) ? (uint8_t)emptyIdx : (uint8_t)oldestIdx;
      clientRateTable[target].clientHash = cHash;
      std::memcpy(clientRateTable[target].clientLabel, labelBuf, sizeof(clientRateTable[target].clientLabel));
      clientRateTable[target].clientLabel[sizeof(clientRateTable[target].clientLabel) - 1] = '\0';
      clientRateTable[target].windowStart = now;
      clientRateTable[target].lastSeen = now;
      clientRateTable[target].totalCount = 1;
      clientRateTable[target].connectCount = 0;

      if (clientRateLimitEnabled && CLIENT_MAX_PACKETS == 0) {
        clientRateTable[target].packetCount = 0;
        clientRateTable[target].droppedCount = 1;
        droppedClientLimitCount++;
        return true;
      }

      clientRateTable[target].packetCount = 1;
      clientRateTable[target].droppedCount = 0;
      return false;
    }

    ClientRateEntry& entry = clientRateTable[matchIdx];
    entry.lastSeen = now;
    entry.totalCount++;

    if ((unsigned long)(now - entry.windowStart) >= CLIENT_WINDOW_MS) {
      entry.windowStart = now;
      entry.packetCount = 0;
    }

    if (!clientRateLimitEnabled) {
      entry.packetCount++;
      return false;
    }

    if (entry.packetCount < CLIENT_MAX_PACKETS) {
      entry.packetCount++;
      return false;
    }

    entry.droppedCount++;
    droppedClientLimitCount++;
    return true;
  }

  bool findGatewaySegment(const std::string& topic, size_t& outStartIdx, size_t& outLen) {
    size_t pos = 0;
    while (pos < topic.size()) {
      size_t nextSlash = topic.find('/', pos);
      size_t segLen = (nextSlash == std::string::npos) ? (topic.size() - pos) : (nextSlash - pos);

      // Meshtastic gateway/node segments look like "!xxxxxxxx" (hex). Validate to avoid false matches.
      if (segLen >= 5 && segLen <= 10 && topic[pos] == '!') {
        bool hexOk = true;
        for (size_t i = 1; i < segLen; i++) {
          if (!std::isxdigit((unsigned char)topic[pos + i])) {
            hexOk = false;
            break;
          }
        }
        if (hexOk) {
          outStartIdx = pos;
          outLen = segLen;
          return true;
        }
      }

      if (nextSlash == std::string::npos) break;
      pos = nextSlash + 1;
    }
    outStartIdx = std::string::npos;
    outLen = 0;
    return false;
  }

  uint32_t hashGatewayId(const std::string& topic, size_t& outStartIdx, size_t& outLen) {
    if (!findGatewaySegment(topic, outStartIdx, outLen)) {
      return 0;
    }
    return hashStringFNV1aNoCase(topic.data() + outStartIdx, outLen);
  }

  bool isGatewayRateLimited(const std::string& topic, const std::string& fallbackClientId) {
    size_t gwStart = std::string::npos;
    size_t gwLen = 0;
    uint32_t gwHash = hashGatewayId(topic, gwStart, gwLen);

    const std::string* sourceStr = &topic;
    if (gwHash == 0 && !fallbackClientId.empty()) {
      if (extractNodeId(fallbackClientId, gwStart, gwLen)) {
        sourceStr = &fallbackClientId;
        gwHash = hashStringFNV1aNoCase(fallbackClientId.data() + gwStart, gwLen);
      }
    }

    if (gwHash == 0 || gwStart == std::string::npos || gwLen == 0) return false;

    unsigned long now = millis();
    int8_t matchIdx = -1;
    int8_t emptyIdx = -1;
    int8_t oldestIdx = 0;

    for (uint8_t i = 0; i < GATEWAY_CACHE_SIZE; i++) {
      if (rateTable[i].gatewayHash == gwHash) {
        matchIdx = i;
        break;
      }
      if (rateTable[i].gatewayHash == 0 && emptyIdx == -1) {
        emptyIdx = i;
      }
      if ((unsigned long)(now - rateTable[i].lastSeen) > (unsigned long)(now - rateTable[oldestIdx].lastSeen)) {
        oldestIdx = i;
      }
    }

    if (matchIdx == -1) {
      uint8_t target = (emptyIdx != -1) ? (uint8_t)emptyIdx : (uint8_t)oldestIdx;
      rateTable[target].gatewayHash = gwHash;

      size_t copyLen = gwLen;
      if (copyLen >= sizeof(rateTable[target].gatewayId)) {
        copyLen = sizeof(rateTable[target].gatewayId) - 1;
      }
      std::memcpy(rateTable[target].gatewayId, sourceStr->data() + gwStart, copyLen);
      rateTable[target].gatewayId[copyLen] = '\0';

      rateTable[target].totalCount = 1;
      rateTable[target].lastRefill = now;
      rateTable[target].lastSeen = now;

      if (!gatewayRateLimitEnabled) {
        rateTable[target].tokens = GATEWAY_BURST_TOKENS;
        rateTable[target].droppedCount = 0;
        return false;
      }

      rateTable[target].tokens = (GATEWAY_BURST_TOKENS > 0) ? (GATEWAY_BURST_TOKENS - 1) : 0;
      rateTable[target].droppedCount = (GATEWAY_BURST_TOKENS > 0) ? 0 : 1;
      if (GATEWAY_BURST_TOKENS == 0) {
        droppedRateLimitCount++;
      }
      return (GATEWAY_BURST_TOKENS == 0);
    }

    GatewayRateEntry& entry = rateTable[matchIdx];
    entry.lastSeen = now;
    entry.totalCount++;

    unsigned long elapsed = now - entry.lastRefill;
    if (GATEWAY_REFILL_MS > 0 && elapsed >= GATEWAY_REFILL_MS) {
      uint32_t newTokens = elapsed / GATEWAY_REFILL_MS;
      uint32_t totalTokens = (uint32_t)entry.tokens + newTokens;
      entry.tokens = (totalTokens > GATEWAY_BURST_TOKENS) ? GATEWAY_BURST_TOKENS : (uint8_t)totalTokens;
      entry.lastRefill += newTokens * GATEWAY_REFILL_MS;
    }

    if (!gatewayRateLimitEnabled) {
      return false;
    }

    if (entry.tokens > 0) {
      entry.tokens--;
      return false;
    }

    entry.droppedCount++;
    droppedRateLimitCount++;
    return true;
  }

  uint32_t hashBurstSignature(const std::string& topic, const std::string& payload) {
    uint32_t hash = 2166136261u;

    // Exclude any "/!gatewayId" segment anywhere in the topic so identical packets
    // heard by multiple gateways produce the exact same signature
    size_t gwStart = std::string::npos;
    size_t gwLen = 0;
    bool hasGw = findGatewaySegment(topic, gwStart, gwLen);

    for (size_t i = 0; i < topic.size(); i++) {
      if (hasGw && i >= gwStart && i < (gwStart + gwLen)) {
        continue;
      }
      hash ^= (uint8_t)topic[i];
      hash *= 16777619u;
    }
    for (char c : payload) {
      hash ^= (uint8_t)c;
      hash *= 16777619u;
    }
    return (hash == 0) ? 1 : hash;
  }

  void copyShortTopic(const std::string& topic, char* outBuf, size_t outSize) {
    if (outSize == 0) return;
    if (topic.size() < outSize) {
      std::memcpy(outBuf, topic.data(), topic.size());
      outBuf[topic.size()] = '\0';
    } else {
      size_t keep = outSize - 4;
      outBuf[0] = '.';
      outBuf[1] = '.';
      outBuf[2] = '.';
      std::memcpy(outBuf + 3, topic.data() + (topic.size() - keep), keep);
      outBuf[outSize - 1] = '\0';
    }
  }

  bool isDuplicateBurst(uint32_t sig, const std::string& topic) {
    unsigned long now = millis();
    for (uint8_t i = 0; i < BURST_CACHE_SIZE; i++) {
      if (burstCache[i].sig == sig && (unsigned long)(now - burstCache[i].timestamp) < BURST_THROTTLE_MS) {
        burstCache[i].hitCount++;
        copyShortTopic(topic, burstCache[i].lastTopic, sizeof(burstCache[i].lastTopic));
        if (duplicateFilterEnabled) {
          droppedDuplicateCount++;
          return true;
        }
        return false;
      }
    }
    burstCache[burstCacheIdx].sig = sig;
    burstCache[burstCacheIdx].timestamp = now;
    burstCache[burstCacheIdx].hitCount = 1;
    copyShortTopic(topic, burstCache[burstCacheIdx].lastTopic, sizeof(burstCache[burstCacheIdx].lastTopic));
    burstCacheIdx = (burstCacheIdx + 1) % BURST_CACHE_SIZE;
    return false;
  }

  std::string getNormalizedNodeKey(const std::string& clientId) {
    size_t nodeStart = 0;
    size_t nodeLen = 0;
    if (extractNodeId(clientId, nodeStart, nodeLen)) {
      std::string key = clientId.substr(0, nodeStart + nodeLen);
      for (size_t i = nodeStart; i < key.size(); i++) {
        key[i] = (char)tolower((unsigned char)key[i]); // normalize node-id hex case
      }
      return key;
    }
    return clientId;
  }

  uint8_t getActiveClientCount(sMQTTClient* ignoreA = nullptr, sMQTTClient* ignoreB = nullptr) {
    uint8_t active = 0;
    for (auto* c : clients) {
      if (c && c != ignoreA && c != ignoreB && c->_client.connected()) {
        active++;
      }
    }
    return active;
  }

  sMQTTClient* evictDuplicateClient(sMQTTClient* newClient) {
    std::string newKey = getNormalizedNodeKey(newClient->getClientId());
    if (newKey.empty()) return nullptr;

    for (auto* c : clients) {
      if (c && c != newClient && getNormalizedNodeKey(c->getClientId()) == newKey) {
        if (c->_client.connected()) {
          Log.print(F("Evicting stale session for node: "));
          Log.println(c->getClientId().c_str());
          c->_client.abort();
          c->_client.stop();
          return c;
        }
      }
    }
    return nullptr;
  }

  void dropPublicPacket(sMQTTPublicClientEvent* pubEvent) {
    pubEvent->_topic.clear();
    pubEvent->_payload.clear();
  }

  void formatPayloadPreview(const std::string& payload, char* outBuf, size_t outSize) {
    if (outSize == 0) return;
    if (payload.empty()) {
      snprintf(outBuf, outSize, "<empty>");
      return;
    }

    size_t pos = 0;
    size_t i = 0;

    if (debugHexPayload) {
      while (i < payload.size() && (pos + 7) < outSize) {
        if (i > 0) {
          outBuf[pos++] = ' ';
        }
        snprintf(outBuf + pos, outSize - pos, "%02X", (uint8_t)payload[i]);
        pos += 2;
        i++;
      }
    } else {
      // Printable ASCII mode (replaces non-printable/binary bytes with '.')
      while (i < payload.size() && (pos + 5) < outSize) {
        uint8_t b = (uint8_t)payload[i];
        outBuf[pos++] = (b >= 32 && b <= 126) ? (char)b : '.';
        i++;
      }
    }

    if (i < payload.size() && (pos + 3) < outSize) {
      outBuf[pos++] = '.';
      outBuf[pos++] = '.';
      outBuf[pos++] = '.';
    }
    outBuf[pos] = '\0';
  }

  void logDebugDrop(const char* reason, const std::string& topic, const std::string& clientId, const std::string& payload) {
    if (!debugVerbose) return;
    char previewBuf[48];
    formatPayloadPreview(payload, previewBuf, sizeof(previewBuf));
    char dbgBuf[240];
    snprintf(dbgBuf, sizeof(dbgBuf), "[DBG DROP:%s] Client=%s | Topic=%s (%u B) | %s: %s\r\n",
             reason,
             clientId.empty() ? "<unknown>" : clientId.c_str(),
             topic.c_str(),
             (unsigned int)payload.size(),
             debugHexPayload ? "HEX" : "ASCII",
             previewBuf);
    Log.print(dbgBuf);
  }

  bool onEvent(sMQTTEvent *event) override {
    switch (event->Type()) {
      case NewClient_sMQTTEventType: {
        if (!mqttRunning) return false;

        sMQTTNewClientEvent *clientEvent = (sMQTTNewClientEvent*)event;
        sMQTTClient* incoming = clientEvent->Client();

        if (!incoming) return false;

        if (clientEvent->Login() != mqttUser || clientEvent->Password() != mqttPass) {
          const std::string& cid = incoming->getClientId();
          char nodeBuf[12] = "-";
          size_t nodeStart = 0;
          size_t nodeLen = 0;
          if (extractNodeId(cid, nodeStart, nodeLen)) {
            size_t copyLen = nodeLen;
            if (copyLen >= sizeof(nodeBuf)) copyLen = sizeof(nodeBuf) - 1;
            std::memcpy(nodeBuf, cid.data() + nodeStart, copyLen);
            nodeBuf[copyLen] = '\0';
          }

          Log.print(F("Auth failed | User: \""));
          Log.print(clientEvent->Login().c_str());
          Log.print(F("\" | ClientID: \""));
          Log.print(cid.c_str());
          Log.print(F("\""));

          if (nodeBuf[0] != '-' || nodeBuf[1] != '\0') {
            Log.print(F(" | Node: "));
            Log.print(nodeBuf);
          }

          Log.print(F(" | IP: "));
          Log.println(incoming->_client.remoteIP());

          recordAuthFailure(clientEvent->Login(), cid, nodeBuf, incoming->_client.remoteIP());
          return false;
        }

        sMQTTClient* evicted = evictDuplicateClient(incoming);
        uint8_t existingActive = getActiveClientCount(evicted, incoming);

        if (existingActive >= MAX_MESH_CLIENTS) {
          Log.print(F("Max clients reached ("));
          Log.print(existingActive);
          Log.println(F("). Rejecting connection."));
          return false;
        }

        incoming->_client.setNoDelay(true);
        incoming->_client.setTimeout(MQTT_CLIENT_TIMEOUT_MS);
        incoming->_client.keepAlive(MQTT_KEEPALIVE_IDLE_S, MQTT_KEEPALIVE_INTVL_S, MQTT_KEEPALIVE_CNT);
        recordClientConnect(incoming);

        {
          IPAddress ip = incoming->_client.remoteIP();
          char connBuf[160];
          snprintf(connBuf, sizeof(connBuf),
                   "Node connected [%s] IP: %u.%u.%u.%u | Active: %u/%u\r\n",
                   incoming->getClientId().c_str(),
                   ip[0], ip[1], ip[2], ip[3],
                   (unsigned)(existingActive + 1),
                   (unsigned)MAX_MESH_CLIENTS);
          Log.print(connBuf);
        }
        break;
      }

      case Public_sMQTTEventType: {
        if (!mqttRunning) return false;
        if (isPurging) return true; // Let internal retain-purge empty packets pass through untouched

        sMQTTPublicClientEvent *pubEvent = (sMQTTPublicClientEvent*)event;
        const std::string& topic = pubEvent->_topic;
        const std::string& payload = pubEvent->_payload;

        if (topic.empty()) {
          // Invalid MQTT PUBLISH topic: drop silently to avoid malformed forwarding/state.
          dropPublicPacket(pubEvent);
          return false;
        }

        totalPublishCount++;
        if (payload.empty()) {
          emptyPayloadCount++;
        }

        std::string pubClientId;
        if (pubEvent->Client()) {
          pubClientId = pubEvent->Client()->getClientId();
        }

        // 1. Track & enforce per-client packet interval limiter
        if (!payload.empty() && isClientRateLimited(pubEvent->Client())) {
          logDebugDrop("CLIENT_LIMIT", topic, pubClientId, payload);
          dropPublicPacket(pubEvent);
          return false;
        }

        // 2. Track & enforce per-gateway token bucket rate limiter
        if (!payload.empty() && isGatewayRateLimited(topic, pubClientId)) {
          logDebugDrop("GW_LIMIT", topic, pubClientId, payload);
          dropPublicPacket(pubEvent);
          return false;
        }

        // 3. Track & drop interleaved duplicate mesh rebroadcasts across gateways
        if (!payload.empty()) {
          uint32_t burstSig = hashBurstSignature(topic, payload);
          if (isDuplicateBurst(burstSig, topic)) {
            logDebugDrop("DUPLICATE", topic, pubClientId, payload);
            dropPublicPacket(pubEvent);
            return false;
          }
        }

        // Record active topic so auto-purge & Telnet 'p' command can clear retained data
        if (!payload.empty()) {
          trackTopic(topic);
        }
        triggerLedPacketFlash();
        passedPublishCount++;

        if (logTraffic) {
          char lineBuf[240];
          if (debugVerbose) {
            char previewBuf[48];
            formatPayloadPreview(payload, previewBuf, sizeof(previewBuf));
            snprintf(lineBuf, sizeof(lineBuf), "[#%lu] %s | Topic: %s (%u B) | %s: %s\r\n",
                     (unsigned long)totalPublishCount,
                     pubClientId.empty() ? "<unknown>" : pubClientId.c_str(),
                     topic.c_str(),
                     (unsigned int)payload.size(),
                     debugHexPayload ? "HEX" : "ASCII",
                     previewBuf);
          } else {
            snprintf(lineBuf, sizeof(lineBuf), "Topic: %s (%u B)\r\n",
                     topic.c_str(),
                     (unsigned int)payload.size());
          }
          Log.print(lineBuf);
        }
        break;
      }

      case LostConnect_sMQTTEventType: {
        uint8_t currentActive = getActiveClientCount();
        char discBuf[72];
        snprintf(discBuf, sizeof(discBuf),
                 "Node disconnected. Active: %u/%u\r\n",
                 (unsigned)currentActive,
                 (unsigned)MAX_MESH_CLIENTS);
        Log.print(discBuf);
        break;
      }
    }
    return true;
  }
};

MeshtasticBroker broker;

// --- MQTT BROKER START / STOP FUNCTIONS ---
void startMqttServer() {
  if (mqttRunning) {
    Log.println(F("MQTT Broker is already RUNNING."));
    return;
  }
  broker.resetStats();
  if (!brokerInitialized) {
    broker.init(MQTT_PORT);
    brokerInitialized = true;
    if (broker._server != nullptr) {
      broker._server->setNoDelay(true);
    }
  } else if (broker._server != nullptr) {
    broker._server->stop(); // ensure a clean listener before re-binding after suspend/restart
    broker._server->begin();
    broker._server->setNoDelay(true);
  }
  mqttRunning = true;
  mqttRestartPendingAfterWifi = false;
  Log.print(F("MQTT Broker STARTED on port "));
  Log.println(MQTT_PORT);
}

void stopMqttServer() {
  if (!mqttRunning) {
    Log.println(F("MQTT Broker is already STOPPED."));
    return;
  }

  mqttRunning = false;
  mqttRestartPendingAfterWifi = false;

  for (auto* c : broker.clients) {
    if (c && c->_client.connected()) {
      c->_client.stop();
    }
  }
  broker.update();

  if (broker._server != nullptr) {
    broker._server->stop();
  }

  Log.println(F("MQTT Broker STOPPED (all clients disconnected, port 1883 closed)."));
}

void printTelnetBanner() {
  if (!telnetClient || !telnetClient.connected()) return;
  TelnetOut.print(F("=== Meshtastic NodeMCU v0.9 MQTT Broker Remote Monitor (10-Client Edition) FW v"));
  TelnetOut.print(FW_VERSION);
  TelnetOut.println(F(" ==="));
  TelnetOut.print(F("MQTT: "));
  TelnetOut.print(mqttRunning ? F("RUNNING") : F("STOPPED"));
  TelnetOut.print(F(" | Client Limit: "));
  TelnetOut.print(clientRateLimitEnabled ? F("ON") : F("OFF"));
  TelnetOut.print(F(" | GW Limit: "));
  TelnetOut.print(gatewayRateLimitEnabled ? F("ON") : F("OFF"));
  TelnetOut.print(F(" | Dupe Filter: "));
  TelnetOut.print(duplicateFilterEnabled ? F("ON") : F("OFF"));
  TelnetOut.print(F(" | Debug: "));
  TelnetOut.print(debugVerbose ? F("ON") : F("OFF"));
  TelnetOut.print(F(" ("));
  TelnetOut.print(debugHexPayload ? F("HEX") : F("ASCII"));
  TelnetOut.print(F(") | Nodes: "));
  TelnetOut.print(broker.getActiveClientCount());
  TelnetOut.print(F("/"));
  TelnetOut.print(MAX_MESH_CLIENTS);
  TelnetOut.print(F(" | Heap: "));
  TelnetOut.print(ESP.getFreeHeap());
  TelnetOut.println(F(" B"));
  TelnetOut.println(F("Commands: 's' = status | 'v' = verbose debug | 'x' = ASCII/HEX | 't' = traffic | 'c' = clear | 'q' = quit"));
  TelnetOut.println(F("          'm' = start/stop | 'k' = client limit | 'l' = gw limit | 'd' = dupe filter | 'z' = reset stats | 'p' = purge retain | 'r' = reboot"));
}

void clearTelnetScreen() {
  if (!telnetClient || !telnetClient.connected()) return;
  TelnetOut.print(F("\033[3J\033[2J\033[H"));
  printTelnetBanner();
}

void printClientRateBreakdown() {
  if (!telnetClient || !telnetClient.connected()) return;

  uint8_t order[CLIENT_RATE_CACHE_SIZE];
  uint8_t count = 0;

  for (uint8_t i = 0; i < CLIENT_RATE_CACHE_SIZE; i++) {
    if (broker.clientRateTable[i].clientHash != 0) {
      order[count++] = i;
    }
  }

  if (count == 0) {
    TelnetOut.print(F("Client Traffic Breakdown (limit: "));
    TelnetOut.print(CLIENT_MAX_PACKETS);
    TelnetOut.print(F(" pkts / "));
    TelnetOut.print(CLIENT_WINDOW_MS / 1000);
    TelnetOut.print(F("s, currently "));
    TelnetOut.print(clientRateLimitEnabled ? F("ON") : F("OFF"));
    TelnetOut.println(F("): (no client traffic recorded yet)"));
    return;
  }

  for (uint8_t i = 0; i < count; i++) {
    for (uint8_t j = i + 1; j < count; j++) {
      const ClientRateEntry& a = broker.clientRateTable[order[i]];
      const ClientRateEntry& b = broker.clientRateTable[order[j]];
      if (b.droppedCount > a.droppedCount || (b.droppedCount == a.droppedCount && b.totalCount > a.totalCount)) {
        uint8_t tmp = order[i];
        order[i] = order[j];
        order[j] = tmp;
      }
    }
  }

  unsigned long now = millis();
  TelnetOut.print(F("Client Traffic Breakdown (limit: "));
  TelnetOut.print(CLIENT_MAX_PACKETS);
  TelnetOut.print(F(" pkts / "));
  TelnetOut.print(CLIENT_WINDOW_MS / 1000);
  TelnetOut.print(F("s, currently "));
  TelnetOut.print(clientRateLimitEnabled ? F("ON") : F("OFF"));
  TelnetOut.println(F("):"));

  for (uint8_t i = 0; i < count; i++) {
    const ClientRateEntry& entry = broker.clientRateTable[order[i]];
    uint16_t activeWindowPkts = ((unsigned long)(now - entry.windowStart) >= CLIENT_WINDOW_MS) ? 0 : entry.packetCount;
    unsigned long ageSec = (now - entry.lastSeen) / 1000;
    TelnetOut.print(F("  * "));
    TelnetOut.print(entry.clientLabel);
    TelnetOut.print(F(" | Total: "));
    TelnetOut.print(entry.totalCount);
    TelnetOut.print(F(" | Dropped: "));
    TelnetOut.print(entry.droppedCount);
    TelnetOut.print(F(" | Window: "));
    TelnetOut.print(activeWindowPkts);
    TelnetOut.print(F("/"));
    TelnetOut.print(CLIENT_MAX_PACKETS);
    TelnetOut.print(F(" | Last seen: "));
    TelnetOut.print(ageSec);
    TelnetOut.println(F("s ago"));
  }
}

void printGatewayThrottleBreakdown() {
  if (!telnetClient || !telnetClient.connected()) return;

  uint8_t order[GATEWAY_CACHE_SIZE];
  uint8_t count = 0;

  for (uint8_t i = 0; i < GATEWAY_CACHE_SIZE; i++) {
    if (broker.rateTable[i].gatewayHash != 0) {
      order[count++] = i;
    }
  }

  if (count == 0) {
    TelnetOut.print(F("Gateway Traffic Breakdown (burst: "));
    TelnetOut.print(GATEWAY_BURST_TOKENS);
    TelnetOut.print(F(" pkts, refill: "));
    TelnetOut.print(GATEWAY_REFILL_MS);
    TelnetOut.print(F("ms, currently "));
    TelnetOut.print(gatewayRateLimitEnabled ? F("ON") : F("OFF"));
    TelnetOut.println(F("): (no gateway traffic recorded yet)"));
    return;
  }

  for (uint8_t i = 0; i < count; i++) {
    for (uint8_t j = i + 1; j < count; j++) {
      const GatewayRateEntry& a = broker.rateTable[order[i]];
      const GatewayRateEntry& b = broker.rateTable[order[j]];
      if (b.droppedCount > a.droppedCount || (b.droppedCount == a.droppedCount && b.totalCount > a.totalCount)) {
        uint8_t tmp = order[i];
        order[i] = order[j];
        order[j] = tmp;
      }
    }
  }

  unsigned long now = millis();
  TelnetOut.print(F("Gateway Traffic Breakdown (burst: "));
  TelnetOut.print(GATEWAY_BURST_TOKENS);
  TelnetOut.print(F(" pkts, refill: "));
  TelnetOut.print(GATEWAY_REFILL_MS);
  TelnetOut.print(F("ms, currently "));
  TelnetOut.print(gatewayRateLimitEnabled ? F("ON") : F("OFF"));
  TelnetOut.println(F("):"));
  for (uint8_t i = 0; i < count; i++) {
    const GatewayRateEntry& entry = broker.rateTable[order[i]];
    unsigned long ageSec = (now - entry.lastSeen) / 1000;
    TelnetOut.print(F("  * "));
    TelnetOut.print(entry.gatewayId);
    TelnetOut.print(F(" | Total: "));
    TelnetOut.print(entry.totalCount);
    TelnetOut.print(F(" | Dropped: "));
    TelnetOut.print(entry.droppedCount);
    TelnetOut.print(F(" | Tokens: "));
    TelnetOut.print(entry.tokens);
    TelnetOut.print(F("/"));
    TelnetOut.print(GATEWAY_BURST_TOKENS);
    TelnetOut.print(F(" | Last seen: "));
    TelnetOut.print(ageSec);
    TelnetOut.println(F("s ago"));
  }
}

void printAuthFailBreakdown() {
  if (!telnetClient || !telnetClient.connected()) return;

  TelnetOut.print(F("MQTT Auth Failures: "));
  TelnetOut.print(broker.authFailCount);
  TelnetOut.print(F(" (showing last "));
  TelnetOut.print(AUTH_FAIL_LOG_SIZE);
  TelnetOut.println(F("):"));

  uint8_t count = 0;
  for (uint8_t i = 0; i < AUTH_FAIL_LOG_SIZE; i++) {
    if (broker.authFailLog[i].used) count++;
  }

  if (count == 0) {
    TelnetOut.println(F("  (none)"));
    return;
  }

  unsigned long now = millis();
  for (uint8_t shown = 0; shown < count; shown++) {
    uint8_t idx = (broker.authFailLogIdx + AUTH_FAIL_LOG_SIZE - 1 - shown) % AUTH_FAIL_LOG_SIZE;
    const AuthFailEntry& entry = broker.authFailLog[idx];
    if (!entry.used) continue;

    unsigned long ageSec = (now - entry.timestamp) / 1000;
    TelnetOut.print(F("  * "));
    TelnetOut.print(ageSec);
    TelnetOut.print(F("s ago | User: "));
    TelnetOut.print(entry.user[0] ? entry.user : "<empty>");
    TelnetOut.print(F(" | ClientID: "));
    TelnetOut.print(entry.clientId[0] ? entry.clientId : "<empty>");
    TelnetOut.print(F(" | Node: "));
    TelnetOut.print(entry.nodeId[0] ? entry.nodeId : "-");
    TelnetOut.print(F(" | IP: "));
    TelnetOut.print(entry.ip[0]);
    TelnetOut.print('.');
    TelnetOut.print(entry.ip[1]);
    TelnetOut.print('.');
    TelnetOut.print(entry.ip[2]);
    TelnetOut.print('.');
    TelnetOut.println(entry.ip[3]);
  }
}

void printDuplicateFilterBreakdown() {
  if (!telnetClient || !telnetClient.connected()) return;

  uint8_t order[BURST_CACHE_SIZE];
  uint8_t count = 0;

  for (uint8_t i = 0; i < BURST_CACHE_SIZE; i++) {
    if (broker.burstCache[i].sig != 0) {
      order[count++] = i;
    }
  }

  TelnetOut.print(F("Duplicate Filter Breakdown (window: "));
  TelnetOut.print(BURST_THROTTLE_MS / 1000);
  TelnetOut.print(F("s, cache: "));
  TelnetOut.print(BURST_CACHE_SIZE);
  TelnetOut.print(F(" slots, currently "));
  TelnetOut.print(duplicateFilterEnabled ? F("ON") : F("OFF"));
  TelnetOut.print(F(", total dropped: "));
  TelnetOut.print(broker.droppedDuplicateCount);
  TelnetOut.print(F("):"));

  if (count == 0) {
    TelnetOut.println(F(" (no recent packets cached)"));
    return;
  }
  TelnetOut.println();

  for (uint8_t i = 0; i < count; i++) {
    for (uint8_t j = i + 1; j < count; j++) {
      const BurstEntry& a = broker.burstCache[order[i]];
      const BurstEntry& b = broker.burstCache[order[j]];
      if (b.hitCount > a.hitCount || (b.hitCount == a.hitCount && b.timestamp > a.timestamp)) {
        uint8_t tmp = order[i];
        order[i] = order[j];
        order[j] = tmp;
      }
    }
  }

  unsigned long now = millis();
  for (uint8_t i = 0; i < count; i++) {
    const BurstEntry& entry = broker.burstCache[order[i]];
    unsigned long ageSec = (now - entry.timestamp) / 1000;
    bool activeInWindow = ((unsigned long)(now - entry.timestamp) < BURST_THROTTLE_MS);
    TelnetOut.print(F("  * Sig: 0x"));
    TelnetOut.print(entry.sig, HEX);
    TelnetOut.print(F(" | Seen: "));
    TelnetOut.print(entry.hitCount);
    TelnetOut.print(F("x | Topic: "));
    TelnetOut.print(entry.lastTopic[0] ? entry.lastTopic : "<unknown>");
    TelnetOut.print(F(" | Age: "));
    TelnetOut.print(ageSec);
    TelnetOut.println(activeInWindow ? F("s (active)") : F("s (expired)"));
  }
}

void resetTelnetAuthBuffer() {
  telnetAuthLen = 0;
  telnetAuthBuf[0] = '\0';
  telnetAuthOverflow = false;
}

void resetTelnetParserState() {
  resetTelnetAuthBuffer();
  telnetIacSkipBytes = 0;
}

void closeTelnetSession(const __FlashStringHelper* reason = nullptr) {
  if (telnetClient && telnetClient.connected()) {
    if (reason != nullptr) {
      TelnetOut.println(reason);
    }
    telnetClient.flush();
    telnetClient.stop();
  }
  telnetAuthed = false;
  resetTelnetParserState();
}

void handleTelnet() {
  if (telnetAuthed && (!telnetClient || !telnetClient.connected())) {
    telnetAuthed = false;
    resetTelnetParserState();
  }

  if (!telnetAuthed && telnetClient && telnetClient.connected() &&
      (unsigned long)(millis() - telnetConnectMs) > TELNET_AUTH_TIMEOUT_MS) {
    closeTelnetSession(F("\r\nAuthentication timeout."));
  }

  if (telnetServer.hasClient()) {
    if (telnetClient && telnetClient.connected()) {
      telnetClient.stop();
    }
    telnetClient = telnetServer.accept();
    telnetClient.setNoDelay(true);
    telnetClient.setTimeout(50); // ms on ESP8266
    telnetConnectMs = millis();
    telnetDroppedBytes = 0;
    resetTelnetParserState();

    if (strlen(telnetPass) == 0) {
      telnetAuthed = true;
      printTelnetBanner();
    } else {
      telnetAuthed = false;
      TelnetOut.print(F("Password: "));
    }
  }

  if (telnetClient && telnetClient.connected() && telnetClient.available()) {
    int rawByte = telnetClient.read();
    if (rawByte < 0) return;

    uint8_t b = (uint8_t)rawByte;

    if (telnetIacSkipBytes > 0) {
      telnetIacSkipBytes--;
      return;
    }

    if (b == 0x00) return;

    if (b == 0xFF) {
      // Minimal Telnet IAC handling: consume CMD + OPT bytes.
      // Common negotiation is IAC (FF) + CMD + OPT (3 bytes total).
      unsigned long iacWaitStart = millis();
      while (telnetClient.available() < 2 && (millis() - iacWaitStart < 10)) {
        yield();
      }
      int avail = telnetClient.available();
      if (avail >= 2) {
        telnetClient.read(); // command
        telnetClient.read(); // option
      } else if (avail == 1) {
        telnetClient.read(); // command
        telnetIacSkipBytes = 1; // skip option on next byte
      } else {
        telnetIacSkipBytes = 2; // skip command+option when they arrive
      }
      return;
    }

    char cmd = (char)b;

    if (!telnetAuthed) {
      if (cmd == '\r' || cmd == '\n') {
        if (telnetAuthLen > 0 || telnetAuthOverflow) {
          telnetAuthBuf[telnetAuthLen] = '\0';
          if (!telnetAuthOverflow && strcmp(telnetAuthBuf, telnetPass) == 0) {
            telnetAuthed = true;
            resetTelnetAuthBuffer();
            TelnetOut.println(F("\r\nAuthenticated."));
            printTelnetBanner();
          } else {
            closeTelnetSession(F("\r\nInvalid password."));
          }
        }
      } else if (cmd == '\b' || (uint8_t)cmd == 0x7F) {
        if (!telnetAuthOverflow && telnetAuthLen > 0) {
          telnetAuthLen--;
          telnetAuthBuf[telnetAuthLen] = '\0';
        }
      } else if ((uint8_t)cmd == 0x03 || (uint8_t)cmd == 0x04) {
        closeTelnetSession(F("\r\nClosing Telnet session. Goodbye!"));
        return;
      } else if ((uint8_t)cmd >= 32) {
        if (telnetAuthLen < sizeof(telnetAuthBuf) - 1) {
          telnetAuthBuf[telnetAuthLen++] = cmd;
          telnetAuthBuf[telnetAuthLen] = '\0';
        } else {
          telnetAuthOverflow = true;
        }
      }
      return;
    }

    if (cmd == '\r' || cmd == '\n') return;

    if (cmd == 'q' || cmd == 'Q' || (uint8_t)cmd == 0x03 || (uint8_t)cmd == 0x04) {
      closeTelnetSession(F("Closing Telnet session. Goodbye!"));
      return;
    } else if (cmd == 'r' || cmd == 'R') {
      TelnetOut.println(F("Rebooting NodeMCU..."));
      telnetClient.flush();
      delay(200);
      setStatusLed(false);
      ESP.restart();
    } else if (cmd == 'm' || cmd == 'M') {
      if (mqttRunning) {
        stopMqttServer();
      } else {
        startMqttServer();
      }
    } else if (cmd == 'v' || cmd == 'V') {
      debugVerbose = !debugVerbose;
      TelnetOut.print(F("Verbose packet & drop debug: "));
      TelnetOut.print(debugVerbose ? F("ON") : F("OFF"));
      TelnetOut.print(F(" (Format: "));
      TelnetOut.print(debugHexPayload ? F("HEX") : F("ASCII"));
      TelnetOut.println(F(")"));
    } else if (cmd == 'x' || cmd == 'X') {
      debugHexPayload = !debugHexPayload;
      TelnetOut.print(F("Verbose payload format: "));
      TelnetOut.println(debugHexPayload ? F("HEX") : F("ASCII"));
    } else if (cmd == 'k' || cmd == 'K') {
      clientRateLimitEnabled = !clientRateLimitEnabled;
      if (clientRateLimitEnabled) {
        for (uint8_t i = 0; i < CLIENT_RATE_CACHE_SIZE; i++) {
          broker.clientRateTable[i].packetCount = 0;
          broker.clientRateTable[i].windowStart = millis();
        }
      }
      TelnetOut.print(F("Per-client interval rate limiting: "));
      TelnetOut.println(clientRateLimitEnabled ? F("ON") : F("OFF"));
    } else if (cmd == 'l' || cmd == 'L') {
      gatewayRateLimitEnabled = !gatewayRateLimitEnabled;
      if (gatewayRateLimitEnabled) {
        for (uint8_t i = 0; i < GATEWAY_CACHE_SIZE; i++) {
          broker.rateTable[i].tokens = GATEWAY_BURST_TOKENS;
          broker.rateTable[i].lastRefill = millis();
        }
      }
      TelnetOut.print(F("Per-gateway rate limiting: "));
      TelnetOut.println(gatewayRateLimitEnabled ? F("ON") : F("OFF"));
    } else if (cmd == 'd' || cmd == 'D') {
      duplicateFilterEnabled = !duplicateFilterEnabled;
      TelnetOut.print(F("Duplicate burst filter: "));
      TelnetOut.println(duplicateFilterEnabled ? F("ON") : F("OFF"));
    } else if (cmd == 'z' || cmd == 'Z') {
      broker.resetStats();
      TelnetOut.println(F("Packet, rate limiter, duplicate, auth-fail, connect & Telnet drop counters/logs reset to 0 (24h auto-reset timer restarted)."));
    } else if (cmd == 'p' || cmd == 'P') {
      if (!mqttRunning) {
        TelnetOut.println(F("Start MQTT broker first ('m') before purging retained topics."));
      } else {
        uint32_t heapBefore = ESP.getFreeHeap();
        size_t purged = broker.purgeRetainedMessages();
        broker.update();
        uint32_t heapAfter = ESP.getFreeHeap();
        TelnetOut.print(F("Purged retained messages across "));
        TelnetOut.print(purged);
        TelnetOut.print(F(" topics | Heap: "));
        TelnetOut.print(heapBefore);
        TelnetOut.print(F(" B -> "));
        TelnetOut.print(heapAfter);
        TelnetOut.println(F(" B"));
      }
    } else if (cmd == 'c' || cmd == 'C') {
      clearTelnetScreen();
    } else if (cmd == 't' || cmd == 'T') {
      logTraffic = !logTraffic;
      TelnetOut.print(F("Live traffic logging: "));
      TelnetOut.println(logTraffic ? F("ON") : F("OFF (Quiet Mode)"));
    } else if (cmd == 's' || cmd == 'S') {
      unsigned long now = millis();
      unsigned long statsAgeSec = (now - lastStatsReset) / 1000;
      unsigned long nextResetSec = (STATS_RESET_INTERVAL_MS > (now - lastStatsReset))
                                   ? ((STATS_RESET_INTERVAL_MS - (now - lastStatsReset)) / 1000)
                                   : 0;

      TelnetOut.print(F("MQTT: "));
      TelnetOut.print(mqttRunning ? F("RUNNING") : F("STOPPED"));
      TelnetOut.print(F(" | Uptime: "));
      TelnetOut.print(now / 1000);
      TelnetOut.print(F("s | Stats Age: "));
      TelnetOut.print(statsAgeSec);
      TelnetOut.print(F("s (Next reset in "));
      TelnetOut.print(nextResetSec);
      TelnetOut.println(F("s)"));

      TelnetOut.print(F("Packets -> Total RX: "));
      TelnetOut.print(broker.totalPublishCount);
      TelnetOut.print(F(" | Passed: "));
      TelnetOut.print(broker.passedPublishCount);
      TelnetOut.print(F(" | Empty: "));
      TelnetOut.print(broker.emptyPayloadCount);
      TelnetOut.print(F(" | Telnet Drops: "));
      TelnetOut.print(telnetDroppedBytes);
      TelnetOut.println(F(" B"));

      TelnetOut.print(F("Filters -> Client Limit: "));
      TelnetOut.print(clientRateLimitEnabled ? F("ON") : F("OFF"));
      TelnetOut.print(F(" (Drops: "));
      TelnetOut.print(broker.droppedClientLimitCount);
      TelnetOut.print(F(") | GW Limit: "));
      TelnetOut.print(gatewayRateLimitEnabled ? F("ON") : F("OFF"));
      TelnetOut.print(F(" (Drops: "));
      TelnetOut.print(broker.droppedRateLimitCount);
      TelnetOut.print(F(") | Dupes: "));
      TelnetOut.print(duplicateFilterEnabled ? F("ON") : F("OFF"));
      TelnetOut.print(F(" (Drops: "));
      TelnetOut.print(broker.droppedDuplicateCount);
      TelnetOut.println(F(")"));

      TelnetOut.print(F("Memory  -> Heap: "));
      TelnetOut.print(ESP.getFreeHeap());
      TelnetOut.print(F(" B | Max Block: "));
      TelnetOut.print(getMaxFreeBlock());
      TelnetOut.print(F(" B | WiFi RSSI: "));
      TelnetOut.print(WiFi.RSSI());
      TelnetOut.print(F(" dBm | Verbose Debug: "));
      TelnetOut.print(debugVerbose ? F("ON") : F("OFF"));
      TelnetOut.print(F(" ("));
      TelnetOut.print(debugHexPayload ? F("HEX") : F("ASCII"));
      TelnetOut.println(F(")"));

      TelnetOut.print(F("Nodes: "));
      TelnetOut.print(broker.getActiveClientCount());
      TelnetOut.print(F("/"));
      TelnetOut.print(MAX_MESH_CLIENTS);
      TelnetOut.print(F(" | Tracked Topics: "));
      TelnetOut.println(broker.seenTopicCount);

      for (auto* c : broker.clients) {
        if (c && c->_client.connected()) {
          TelnetOut.print(F("  -> ID: "));
          TelnetOut.print(c->getClientId().c_str());
          TelnetOut.print(F(" | IP: "));
          TelnetOut.print(c->_client.remoteIP());
          TelnetOut.print(F(" | Connects: "));
          TelnetOut.println(broker.getClientConnectCount(c));
        }
      }

      printAuthFailBreakdown();
      printClientRateBreakdown();
      printGatewayThrottleBreakdown();
      printDuplicateFilterBreakdown();
    }
  }
}

void connectWiFi() {
  WiFi.persistent(false);   // never write Wi-Fi config to flash
  WiFi.mode(WIFI_STA);
  WiFi.disconnect(true);    // clear stale session state before a clean boot connect
  delay(100);
  WiFi.setSleepMode(WIFI_NONE_SLEEP);
  WiFi.setOutputPower(20.5);
  WiFi.setAutoReconnect(true);
  WiFi.hostname("meshtastic-mqtt-broker");

  // Uncomment if using Static IP above:
  // WiFi.config(local_IP, gateway, subnet, primaryDNS);

  WiFi.begin(WIFI_SSID, WIFI_PASSWORD);

  Log.print(F("Connecting to WiFi"));
  unsigned long startAttempt = millis();
  bool ledToggle = false;

  while (WiFi.status() != WL_CONNECTED) {
    ledToggle = !ledToggle;
    setStatusLed(ledToggle);
    delay(150);
    Log.print('.');
    yield();

    if ((unsigned long)(millis() - startAttempt) > SETUP_WIFI_TIMEOUT_MS) {
      Log.println(F("\nWiFi timeout at boot. Restarting..."));
      setStatusLed(false);
      delay(100);
      ESP.restart();
    }
  }

  setStatusLed(false);
  wasConnected = true;
  wifiLostTimestamp = 0;

  Log.println(); // end the "Connecting..." dot line
  if (MDNS.begin("meshtastic-mqtt-broker")) {
    MDNS.addService("mqtt", "tcp", MQTT_PORT);
    Log.println(F("mDNS: meshtastic-mqtt-broker.local"));
  } else {
    Log.println(F("mDNS start failed (continuing without mDNS)."));
  }

  Log.print(F("Broker IP: "));
  Log.print(WiFi.localIP());
  Log.print(F(" | RSSI: "));
  Log.print(WiFi.RSSI());
  Log.print(F(" dBm | CH: "));
  Log.println(WiFi.channel());
}

void setup() {
  pinMode(STATUS_LED_PIN, OUTPUT);
  setStatusLed(true); // Turn on briefly during boot init

  Serial.begin(115200);
  delay(100);

  decryptCredentials(); // decrypt WiFi/MQTT/Telnet credentials before use

  lastHeapCheck = millis();
  lastStatsReset = millis();

  connectWiFi();

  startMqttServer();
  telnetServer.begin();
  telnetServer.setNoDelay(true);

  Log.print(F("Remote Serial Monitor ready on Telnet port "));
  Log.println(TELNET_PORT);
}

void loop() {
  updateStatusLed();

  // Periodic 24-hour statistics reset (rollover-safe unsigned subtraction)
  if ((unsigned long)(millis() - lastStatsReset) >= STATS_RESET_INTERVAL_MS) {
    broker.resetStats();
    Log.println(F("24-hour periodic reset: packet, rate limiter, duplicate, auth-fail, connect & Telnet drop counters/logs cleared."));
  }

  if (WiFi.status() == WL_CONNECTED) {
    if (!wasConnected) {
      IPAddress ip = WiFi.localIP();
      char wifiBuf[96];
      snprintf(wifiBuf, sizeof(wifiBuf), "WiFi restored. IP: %u.%u.%u.%u | RSSI: %d dBm\r\n", ip[0], ip[1], ip[2], ip[3], WiFi.RSSI());
      Log.print(wifiBuf);

      // Re-establish mDNS after Wi-Fi reconnect.
      if (MDNS.begin("meshtastic-mqtt-broker")) {
        MDNS.addService("mqtt", "tcp", MQTT_PORT);
      }

      // Refresh listener sockets after a Wi-Fi drop to avoid stale half-open server state.
      telnetServer.stop();
      telnetServer.begin();
      telnetServer.setNoDelay(true);

      if (mqttRestartPendingAfterWifi && mqttRunning && broker._server != nullptr) {
        for (auto* c : broker.clients) {
          if (c && c->_client.connected()) {
            c->_client.stop();
          }
        }
        broker.update();
        broker._server->stop();
        broker._server->begin();
        broker._server->setNoDelay(true);
        Log.println(F("MQTT listener restarted after Wi-Fi reconnect."));
      }
      mqttRestartPendingAfterWifi = false;

      wasConnected = true;
      wifiLostTimestamp = 0;
      lastWifiReconnectKickMs = 0;
    }

    MDNS.update();
    handleTelnet();

    // Drain up to 8 queued packets per loop pass while yielding to the Wi-Fi/WDT stack
    if (mqttRunning) {
      for (uint8_t i = 0; i < 8; i++) {
        broker.update();
        yield();
      }
    }

  } else {
    if (wasConnected || wifiLostTimestamp == 0) {
      Log.println(F("WiFi dropped! Waiting for auto-reconnect..."));

      if (telnetClient && telnetClient.connected()) {
        telnetClient.stop();
      }
      telnetAuthed = false;
      resetTelnetParserState();

      // Suspend MQTT sockets/listener while Wi-Fi is down; resume cleanly on reconnect.
      if (mqttRunning) {
        mqttRestartPendingAfterWifi = true;
        for (auto* c : broker.clients) {
          if (c && c->_client.connected()) {
            c->_client.stop();
          }
        }
        broker.update();
        if (broker._server != nullptr) {
          broker._server->stop();
        }
        Log.println(F("MQTT clients/listener suspended until Wi-Fi returns."));
      }

      wasConnected = false;
      wifiLostTimestamp = millis();
      lastWifiReconnectKickMs = 0;
    }

    // If auto-reconnect stalls, explicitly kick the SDK before the reboot watchdog fires.
    if (wifiLostTimestamp != 0) {
      unsigned long nowMs = millis();
      if ((unsigned long)(nowMs - wifiLostTimestamp) >= WIFI_RECONNECT_KICK_MS &&
          (unsigned long)(nowMs - lastWifiReconnectKickMs) >= WIFI_RECONNECT_KICK_MS) {
        lastWifiReconnectKickMs = nowMs;
        Log.println(F("WiFi reconnect kick..."));
        WiFi.reconnect();
      }
    }

    if ((unsigned long)(millis() - wifiLostTimestamp) > WIFI_DISCONNECT_MAX_MS) {
      Log.println(F("WiFi lost >60s. Restarting NodeMCU..."));
      setStatusLed(false);
      delay(100);
      ESP.restart();
    }
  }

  // Health & heap fragmentation check
  if ((unsigned long)(millis() - lastHeapCheck) >= HEALTH_CHECK_INTERVAL_MS) {
    lastHeapCheck = millis();
    uint32_t freeHeap = ESP.getFreeHeap();
    uint32_t maxBlock = getMaxFreeBlock();

    char healthBuf[220];
    snprintf(healthBuf, sizeof(healthBuf),
             "MQTT: %s | Active Nodes: %u/%u | RX: %lu | Client Drops: %lu | GW Drops: %lu | Dupes: %lu | Heap: %lu B | Max Block: %lu | RSSI: %d dBm\r\n",
             mqttRunning ? "ON" : "OFF",
             (unsigned)broker.getActiveClientCount(),
             (unsigned)MAX_MESH_CLIENTS,
             (unsigned long)broker.totalPublishCount,
             (unsigned long)broker.droppedClientLimitCount,
             (unsigned long)broker.droppedRateLimitCount,
             (unsigned long)broker.droppedDuplicateCount,
             (unsigned long)freeHeap,
             (unsigned long)maxBlock,
             WiFi.RSSI());
    Log.print(healthBuf);

    // Step 1: Auto-purge retained messages if heap or block size hits warning threshold
    // Only purge when Wi-Fi is up and the broker listener is active (not suspended during reconnect).
    if (WiFi.status() == WL_CONNECTED && mqttRunning && !mqttRestartPendingAfterWifi &&
        broker.seenTopicCount > 0 &&
        (freeHeap < AUTO_PURGE_HEAP || maxBlock < AUTO_PURGE_BLOCK)) {
      size_t purged = broker.purgeRetainedMessages();
      broker.update();
      freeHeap = ESP.getFreeHeap();
      maxBlock = getMaxFreeBlock();
      char purgeBuf[140];
      snprintf(purgeBuf, sizeof(purgeBuf),
               "Auto-purged %u retained topics -> Heap: %lu B | Max Block: %lu\r\n",
               (unsigned)purged,
               (unsigned long)freeHeap,
               (unsigned long)maxBlock);
      Log.print(purgeBuf);
    }

    // Step 2: Reboot only if RAM remains critically low or fragmented after purging
    if (freeHeap < MIN_SAFE_HEAP || maxBlock < MIN_SAFE_BLOCK) {
      Log.println(F("Heap fragmented/low. Restarting to clear RAM..."));
      setStatusLed(false);
      ESP.restart();
    }
  }

  yield();
}
