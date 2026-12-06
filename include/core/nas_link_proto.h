// nas_link_proto.h - the ESP-NOW link between a board (DogC, QuasiLink) and QuasiPC
// (QuasiOS's ESP Server, part of its NAS: "NAS" below means QuasiPC).
//
// THE SAME FILE lives in both projects (DogC: include/core/, QuasiOS: src/ and extras/QuasiLink/src/):
// keep the two copies identical.
//
// Frames are at most 250 bytes (ESP-NOW v1 limit: works with every ESP32 and
// keeps the buffers tiny). Every frame starts with a 12-byte header:
//   'N' 'L' ver type | kid[4] (key id, 0 while pairing) | seq (uint32 LE)
//
// Pairing (plain frames, the 6-digit PIN shown by the NAS proves who is who):
//   PAIR_REQ  dev->broadcast  pubD[32] homeCh nameLen name proof[16]
//   PAIR_OK   NAS->dev        pubN[32] nasCh  nameLen name proof[16]
//   PAIR_NO   NAS->dev        code
// proof = HMAC-SHA256(PIN, ...) cut to 16 bytes. Both sides do an X25519
// key exchange: the shared key never travels over the air, and someone who
// only listens can't compute it even if they guess the PIN later.
//
// Session (everything below is AES-128-GCM, 16-byte tag, header = AAD):
//   HELLO     dev->NAS  ext nonceD[7] (AAD) | time u32, homeCh u8 [, caps u8]
//                       caps (optional, newer boards): C_MAIL = it takes commands and
//                       questions (below). A NAS that doesn't know caps ignores the byte.
//   HELLO_OK  NAS->dev  ext nonceD[7] (AAD) | sess[7], time u32, nasCh u8, flags u8
//   NOSESS    NAS->dev  plain header: "say HELLO again" (the NAS restarted)
//   UNPAIRED  NAS->dev  plain header (same kid, same seq): "this key is not paired here any
//                       more" (the board was removed on the NAS, or paired again over HTTP).
//                       Not encrypted, so anyone could fake it: show "pair again", don't
//                       delete the key because of it. Accept it only from the NAS's own
//                       MAC address: a broadcast HELLO gets UNPAIRED from every other
//                       QuasiPC in range too.
//   MAIL      NAS->dev  plain header (its kid), seq 0: "I have a command or a question
//                       for you: send POLL". Not encrypted and carries nothing: a fake one
//                       only makes the board ask. Accept it only from the NAS's MAC address.
//   PING      NAS->dev  plain header, seq 0: "are you on?". Nothing to do and nothing to
//                       answer: the board's Wi-Fi chip acknowledges the frame by itself
//                       (even with ESP-NOW off), and that is the answer. Ignore it.
//   LOG       dev->NAS  nameLen name text...              (appended to the log of the day)
//   FBEGIN    dev->NAS  nameLen name size u32             (a whole file follows)
//   FDATA     dev->NAS  offset u32 data...
//   FEND      dev->NAS  crc32 u32                         (the file replaces the old copy)
//   STATUS    dev->NAS  stateLen state text...            (the device's state, e.g. "guarding";
//                                                          QuasiPets shows it for the DogC pet)
//   LIST      dev->NAS  pathLen path start u16            (a folder, from entry number `start`)
//   GET       dev->NAS  pathLen path offset u32           (a piece of a file)
//   POLL      dev->NAS  (nothing)                         "what do you have for me?" -> REPLY:
//                       ST_OK: value = how many more wait after this one, data =
//                       kind u8 (K_CMD / K_ASK) id u16 nameLen u8 name text...
//                       ST_NOTFOUND: nothing waits. ST_DENIED: no Commands permission.
//   ANSWER    dev->NAS  id u16 result u8 (RES_OK / RES_FAIL / RES_UNKNOWN) text...   -> ACK
//                       (to a command: done or not, and why; to a question: the answer)
//   ACK       NAS->dev  status u8, value u32              (same seq as the request)
//   REPLY     NAS->dev  status u8, value u32, data...     (answer to LIST / GET, same seq)
// Commands and questions (NAS -> board) never travel as frames the NAS starts: the
// board fetches them with POLL, so every encrypted frame still answers one of the
// board's own (same nonces as above). A board that sent caps C_MAIL learns that
// something waits from MAIL, or from the bit ST_MAIL in the status of any ACK / REPLY
// (only set for such boards: older ones never see it). Boards that sleep find them
// when they wake: a command waits on the NAS until it expires (the rule chooses).
// Needs the Commands permission on the NAS (off by default) and Q Automate's
// "Commands and questions to devices" (off by default).
// Paths (LIST, GET, and the name in FBEGIN): "files/x", "logs/x" = the device's
// own folder (always readable); "shared/..." = the /Shared folder of the NAS
// (needs the Read permission); FBEGIN "shared/x" publishes /Shared/<device>/x
// (needs Send, like LOG, FBEGIN and STATUS). HELLO_OK tells the permissions.
// LIST reply: value = entries in the folder; data = entries from `start`, each
//   flags u8 (1 = folder) | size u32 | nameLen u8 | name   (as many as fit)
// GET reply: value = the file's size; data = up to REPLY_DATA bytes from offset.
// Nonce = base[7] | direction (0 dev->NAS, 1 NAS->dev) | seq. The device
// sends one frame at a time and repeats the same bytes until it gets the ACK;
// the NAS answers a repeated seq with the same cached ACK, so a nonce is never
// used for two different messages. seq only grows inside a session: old frames
// can't be replayed.
#pragma once
#include <stdint.h>
#include <string.h>
#include <esp_random.h>
#include <mbedtls/gcm.h>
#include <mbedtls/sha256.h>
#include <mbedtls/md.h>
#include <mbedtls/ecp.h>
#include <mbedtls/ecdh.h>

namespace nlp {

static const uint8_t M0 = 'N', M1 = 'L', VER = 1;
static const size_t FRAME_MAX = 250;
static const size_t HDR = 12;
static const size_t TAG = 16;
static const size_t BODY_MAX = FRAME_MAX - HDR - TAG;   // 222 bytes of encrypted payload
static const size_t DATA_MAX = BODY_MAX - 4;            // file bytes per FDATA
static const uint8_t DEVNAME_MAX = 24;
static const uint8_t PIN_LEN = 6;
static const uint8_t PATH_MAX_LEN = 64;                 // paths in LIST / GET / FBEGIN
static const size_t REPLY_DATA = BODY_MAX - 5;          // 217 bytes of data per REPLY

enum : uint8_t {
  T_PAIR_REQ = 0x01, T_PAIR_OK = 0x02, T_PAIR_NO = 0x03,
  T_HELLO = 0x10, T_HELLO_OK = 0x11, T_NOSESS = 0x12, T_UNPAIRED = 0x13, T_PING = 0x14, T_MAIL = 0x15,
  T_LOG = 0x20, T_FBEGIN = 0x21, T_FDATA = 0x22, T_FEND = 0x23, T_STATUS = 0x24,
  T_LIST = 0x25, T_GET = 0x26, T_POLL = 0x27, T_ANSWER = 0x28, T_STATS = 0x29,
  T_ACK = 0x30, T_REPLY = 0x31,
};
// ACK status
enum : uint8_t { ST_OK = 0, ST_BUSY = 1, ST_NOSPACE = 2, ST_BADNAME = 3, ST_OFFSET = 4, ST_CRC = 5, ST_TOOBIG = 6, ST_NOFILE = 7,
                 ST_DENIED = 8, ST_NOTFOUND = 9 };
static const uint8_t ST_MAIL = 0x80;   // bit added to an ACK / REPLY status: something waits (boards with C_MAIL only)
// PAIR_NO codes
enum : uint8_t { NO_CLOSED = 1, NO_PIN = 2, NO_FULL = 3, NO_NAME = 4, NO_CHANNEL = 5 };
// HELLO_OK flags
enum : uint8_t { F_STORAGE = 1, F_SEND = 2, F_READ = 4, F_CMD = 8 };
// HELLO caps
enum : uint8_t { C_MAIL = 1 };
// What POLL hands over, and how an ANSWER went
enum : uint8_t { K_CMD = 1, K_ASK = 2 };
enum : uint8_t { RES_OK = 0, RES_FAIL = 1, RES_UNKNOWN = 2 };
static const uint8_t MAILNAME_MAX = 24;                 // a command's or question's name: a-z 0-9 - _
static const uint8_t STATS_MAX = 200;                   // STATS: "cpu=12 ram=40 gpu=5 bat=80 disk.C=61 every=5" (Remote Stats)

inline void putU32(uint8_t *p, uint32_t v) { p[0] = v; p[1] = v >> 8; p[2] = v >> 16; p[3] = v >> 24; }
inline uint32_t getU32(const uint8_t *p) { return p[0] | (p[1] << 8) | (p[2] << 16) | ((uint32_t)p[3] << 24); }

inline void putHdr(uint8_t *f, uint8_t type, const uint8_t *kid, uint32_t seq) {
  f[0] = M0; f[1] = M1; f[2] = VER; f[3] = type;
  if (kid) memcpy(f + 4, kid, 4); else memset(f + 4, 0, 4);
  putU32(f + 8, seq);
}
inline bool isFrame(const uint8_t *f, size_t len) { return len >= HDR && len <= FRAME_MAX && f[0] == M0 && f[1] == M1 && f[2] == VER; }
inline uint8_t typeOf(const uint8_t *f) { return f[3]; }
inline const uint8_t *kidOf(const uint8_t *f) { return f + 4; }
inline uint32_t seqOf(const uint8_t *f) { return getU32(f + 8); }

inline bool sameBytes(const uint8_t *a, const uint8_t *b, size_t n) {   // constant time
  uint8_t d = 0;
  for (size_t i = 0; i < n; i++) d |= a[i] ^ b[i];
  return d == 0;
}

inline void nonce(uint8_t out[12], const uint8_t base[7], uint8_t dir, uint32_t seq) {
  memcpy(out, base, 7);
  out[7] = dir;
  putU32(out + 8, seq);
}

// Encrypts in place: frame = [aadLen bytes of header (+ext)] [bodyLen bytes of plaintext].
// Appends the tag. Returns the frame length, 0 on error.
inline size_t seal(const uint8_t key[16], const uint8_t base[7], uint8_t dir, uint8_t *frame, size_t aadLen, size_t bodyLen) {
  if (aadLen + bodyLen + TAG > FRAME_MAX) return 0;
  uint8_t iv[12], tmp[BODY_MAX];
  nonce(iv, base, dir, seqOf(frame));
  mbedtls_gcm_context g;
  mbedtls_gcm_init(&g);
  int r = mbedtls_gcm_setkey(&g, MBEDTLS_CIPHER_ID_AES, key, 128);
  if (!r) r = mbedtls_gcm_crypt_and_tag(&g, MBEDTLS_GCM_ENCRYPT, bodyLen, iv, 12, frame, aadLen, frame + aadLen, tmp,
                                        TAG, frame + aadLen + bodyLen);
  mbedtls_gcm_free(&g);
  if (r) return 0;
  memcpy(frame + aadLen, tmp, bodyLen);
  return aadLen + bodyLen + TAG;
}

// Checks and decrypts in place. Returns the body length, -1 if the frame is not genuine.
inline int unseal(const uint8_t key[16], const uint8_t base[7], uint8_t dir, uint8_t *frame, size_t len, size_t aadLen) {
  if (len < aadLen + TAG) return -1;
  size_t bodyLen = len - aadLen - TAG;
  uint8_t iv[12], tmp[BODY_MAX];
  if (bodyLen > BODY_MAX) return -1;
  nonce(iv, base, dir, seqOf(frame));
  mbedtls_gcm_context g;
  mbedtls_gcm_init(&g);
  int r = mbedtls_gcm_setkey(&g, MBEDTLS_CIPHER_ID_AES, key, 128);
  if (!r) r = mbedtls_gcm_auth_decrypt(&g, bodyLen, iv, 12, frame, aadLen, frame + aadLen + bodyLen, TAG, frame + aadLen, tmp);
  mbedtls_gcm_free(&g);
  if (r) return -1;
  memcpy(frame + aadLen, tmp, bodyLen);
  return (int)bodyLen;
}

// ---------- pairing helpers ----------
inline int rng(void *, unsigned char *b, size_t n) { esp_fill_random(b, n); return 0; }

// HMAC-SHA256(pin, msg) cut to 16 bytes
inline void proof(const char *pin, const uint8_t *msg, size_t len, uint8_t out[16]) {
  uint8_t full[32];
  mbedtls_md_hmac(mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), (const uint8_t *)pin, strlen(pin), msg, len, full);
  memcpy(out, full, 16);
}

// X25519 key pair, only alive during pairing (a few KB of heap, freed right after)
struct KeyPair {
  mbedtls_ecp_group grp;
  mbedtls_mpi d;
  mbedtls_ecp_point q;
  uint8_t pub[32];
};
inline bool kpGen(KeyPair &k) {
  mbedtls_ecp_group_init(&k.grp);
  mbedtls_mpi_init(&k.d);
  mbedtls_ecp_point_init(&k.q);
  size_t olen = 0;
  return mbedtls_ecp_group_load(&k.grp, MBEDTLS_ECP_DP_CURVE25519) == 0 &&
         mbedtls_ecp_gen_keypair(&k.grp, &k.d, &k.q, rng, nullptr) == 0 &&
         mbedtls_ecp_point_write_binary(&k.grp, &k.q, MBEDTLS_ECP_PF_UNCOMPRESSED, &olen, k.pub, 32) == 0 && olen == 32;
}
inline void kpFree(KeyPair &k) {
  mbedtls_ecp_point_free(&k.q);
  mbedtls_mpi_free(&k.d);
  mbedtls_ecp_group_free(&k.grp);
}
// Key id: tells the NAS which paired device a frame is from, without revealing the key
inline void kidFor(const uint8_t key[16], uint8_t kid[4]) {
  uint8_t buf[22], h[32];
  memcpy(buf, "NLkid1", 6);
  memcpy(buf + 6, key, 16);
  mbedtls_sha256(buf, sizeof buf, h, 0);
  memcpy(kid, h, 4);
}

// Session key + key id from the shared secret
inline bool kpDerive(KeyPair &k, const uint8_t peer[32], const uint8_t pubDev[32], const uint8_t pubNas[32],
                     uint8_t key[16], uint8_t kid[4]) {
  mbedtls_ecp_point p;
  mbedtls_mpi z;
  mbedtls_ecp_point_init(&p);
  mbedtls_mpi_init(&z);
  uint8_t buf[6 + 32 * 3];
  bool ok = mbedtls_ecp_point_read_binary(&k.grp, &p, peer, 32) == 0 &&
            mbedtls_ecdh_compute_shared(&k.grp, &z, &p, &k.d, rng, nullptr) == 0 &&
            mbedtls_mpi_write_binary_le(&z, buf + 6, 32) == 0;
  mbedtls_ecp_point_free(&p);
  mbedtls_mpi_free(&z);
  if (!ok) return false;
  uint8_t h[32];
  memcpy(buf, "NLkey1", 6);
  memcpy(buf + 38, pubDev, 32);
  memcpy(buf + 70, pubNas, 32);
  mbedtls_sha256(buf, sizeof buf, h, 0);
  memcpy(key, h, 16);
  kidFor(key, kid);
  memset(buf, 0, sizeof buf);
  memset(h, 0, sizeof h);
  return true;
}

// Builds the message a PAIR proof covers: tag | a | b | c
inline size_t proofMsg(uint8_t *out, const char *tag, const uint8_t *a, size_t al, const uint8_t *b, size_t bl,
                       const uint8_t *c, size_t cl) {
  size_t n = strlen(tag);
  memcpy(out, tag, n);
  memcpy(out + n, a, al); n += al;
  memcpy(out + n, b, bl); n += bl;
  memcpy(out + n, c, cl); n += cl;
  return n;
}

}  // namespace nlp
