/* CANguard sessions over the UART CAN bridge. */
#include "canguard.h"
#include "../../include/canguard.h"
#include "cli.h"
#include <aes.h>
#include <blake2.h>
#include <c25519.h>
#include <stdio.h>
#include <string.h>

#define REPLY_TIMEOUT_US 2000000
#define SEND_GAP_US      100000

/* One attempt: KEYSHARE -> confirmation -> ready for explicit sends.
   UART submission is not a delivery acknowledgement. */
enum session_state
{
        SESSION_IDLE,
        SESSION_WAIT_KEYSHARE,
        SESSION_CONFIRMING,
        SESSION_CONNECTED,
        SESSION_WAIT_CONFIRMATION,
};

struct session
{
        enum session_state state;
        uint64_t deadline;
        uint64_t connected_since;
        uint32_t rx_frames;
        uint32_t tx_frames;
        uint8_t nonce[8];
        uint8_t data_key[32];
        uint8_t mac_key[32];
        uint8_t recv_data_key[32];
        uint8_t recv_mac_key[32];
        uint32_t recv_counter;
        uint32_t peer_addr;
        /* Keep the selected peer after teardown so reconnect can retry it. */
        uint32_t peer_base;
        uint32_t counter;
};

static struct session sessions[CANGUARD_PORTS];
static uint8_t private_key[32];
static uint8_t public_key[32];
static uint32_t attempts;
static uint32_t completed;
static const char *last_result = "not started";

int hkdf_hmac_blake2s(uint8_t *out, size_t outlen, uint8_t *key, size_t keylen,
                      uint8_t *salt, size_t saltlen, uint8_t *info,
                      size_t infolen);

static void put_le32(uint8_t *out, uint32_t value)
{
        for (int i = 0; i < 4; i++)
                out[i] = value >> (8 * i);
}

static uint32_t get_le32(const uint8_t *in)
{
        return (uint32_t) in[0] | ((uint32_t) in[1] << 8)
             | ((uint32_t) in[2] << 16) | ((uint32_t) in[3] << 24);
}

static void put_be32(uint8_t *out, uint32_t value)
{
        for (int i = 0; i < 4; i++)
                out[i] = value >> (24 - i * 8);
}

/* Volatile writes prevent the compiler from removing secret cleanup. */
static void clear_secret(void *data, size_t len)
{
        volatile uint8_t *out = data;

        while (len--)
                *out++ = 0;
}

static void clear_session(struct session *session)
{
        clear_secret(session->nonce, sizeof(session->nonce));
        clear_secret(session->data_key, sizeof(session->data_key));
        clear_secret(session->mac_key, sizeof(session->mac_key));
        clear_secret(session->recv_data_key, sizeof(session->recv_data_key));
        clear_secret(session->recv_mac_key, sizeof(session->recv_mac_key));
        session->recv_counter    = 0;
        session->connected_since = 0;
        session->rx_frames       = 0;
        session->tx_frames       = 0;
        session->deadline        = 0;
        session->peer_addr       = 0;
        session->counter         = 0;
        session->state           = SESSION_IDLE;
}

void canguard_init(void)
{
        memset(sessions, 0, sizeof(sessions));
        attempts    = 0;
        completed   = 0;
        last_result = "not started";
        canguard_random_bytes(private_key, sizeof(private_key));
        c25519_prepare(private_key);
        c25519_smult(public_key, c25519_base_x, private_key);
}

int canguard_disconnect(unsigned port)
{
        struct session *session =
            port && port <= CANGUARD_PORTS ? &sessions[port - 1] : NULL;
        uint8_t stop[20] = {0};

        if (!session || !session->peer_addr) {
                cli_printf("No connection on local port %u.\n", port);
                return -1;
        }
        stop[0] = (CANGUARD_VER << 4) | (session->peer_addr & 15);
        stop[3] = CANGUARD_LINKSTOP;
        put_le32(stop + 4, CANGUARD_NODE_ADDR);
        stop[8] = CANGUARD_END;
        canguard_send_frame(session->peer_base, stop, sizeof(stop));
        clear_session(session);
        last_result = "disconnected locally; LINKSTOP submitted";
        cli_printf("Disconnected local port %u; LINKSTOP submitted.\n", port);
        return 0;
}

static int start_session(unsigned port, uint32_t base, uint64_t now)
{
        struct session *session = &sessions[port - 1];
        uint8_t data[64]        = {0};

        session->peer_base = base;
        clear_session(session);
        attempts++;
        last_result = "in progress";
        canguard_random_bytes(session->nonce, sizeof(session->nonce));
        data[0] = (CANGUARD_VER << 4) | port;
        data[3] = CANGUARD_KEYSHARE;
        put_le32(data + 4, CANGUARD_NODE_ADDR);
        memcpy(data + 8, session->nonce, 8);
        memcpy(data + 16, "Pico 2 W", 8);
        memcpy(data + 32, public_key, 32);
        session->state    = SESSION_WAIT_KEYSHARE;
        session->deadline = now + REPLY_TIMEOUT_US;
        cli_printf("CANguard: requesting link 0x%08lx:%u -> 0x%08lx\n",
                   (unsigned long) CANGUARD_NODE_ADDR, port,
                   (unsigned long) session->peer_base);
        canguard_send_frame(session->peer_base, data, sizeof(data));
        session->tx_frames++;
        return 0;
}

int canguard_connect(uint32_t base, uint64_t now)
{
        unsigned free_port = 0;

        if (base < 0x100 || base > 0x1ffffff0 || (base & 15)
            || base == CANGUARD_NODE_ADDR)
        {
                cli_printf("Invalid peer base address: 0x%08lx.\n",
                           (unsigned long) base);
                return -1;
        }
        for (unsigned i = 0; i < CANGUARD_PORTS; i++) {
                if (sessions[i].state == SESSION_IDLE) {
                        if (!free_port)
                                free_port = i + 1;
                } else if (sessions[i].peer_base == base) {
                        cli_printf("Peer already assigned to local port %u; "
                                   "use reconnect %u.\n",
                                   i + 1, i + 1);
                        return -1;
                }
        }
        if (!free_port) {
                cli_printf("No free local ports (1-15).\n");
                return -1;
        }
        return start_session(free_port, base, now);
}

int canguard_reconnect(unsigned port, uint64_t now)
{
        struct session *session =
            port && port <= CANGUARD_PORTS ? &sessions[port - 1] : NULL;
        if (!session || !session->peer_base) {
                cli_printf("No peer assigned to local port %u.\n", port);
                return -1;
        }
        for (unsigned i = 0; i < CANGUARD_PORTS; i++) {
                if (i + 1 != port && sessions[i].state != SESSION_IDLE
                    && sessions[i].peer_base == session->peer_base)
                {
                        cli_printf("Peer is now assigned to local port %u; use "
                                   "reconnect %u.\n",
                                   i + 1, i + 1);
                        return -1;
                }
        }
        if (session->state == SESSION_WAIT_KEYSHARE
            || session->state == SESSION_CONFIRMING
            || session->state == SESSION_WAIT_CONFIRMATION)
        {
                cli_printf(
                    "Connection attempt already in progress on port %u.\n",
                    port);
                return -1;
        }
        if (session->state == SESSION_CONNECTED)
                canguard_disconnect(port);
        return start_session(port, session->peer_base, now);
}

/* Pad before encryption: CAN-FD lengths include the four-byte MAC, and
   the protocol does not carry the original plaintext length. */
static int send_encrypted(struct session *session, const uint8_t *plaintext,
                          size_t len)
{
        static const uint8_t sizes[] = {8, 12, 16, 20, 24, 32, 48, 64};
        struct aes_ctx aes;
        uint8_t blocks[64]   = {0};
        uint8_t data[64]     = {0};
        uint8_t tag_data[72] = {0};
        size_t wire_len      = len + 4;

        if (!len || len > 60 || session->counter > UINT32_MAX - 4)
                return -1;
        for (size_t i = 0; i < sizeof(sizes); i++) {
                if (wire_len <= sizes[i]) {
                        /* Lengths up to eight bytes need no DLC rounding. */
                        if (wire_len > 8)
                                wire_len = sizes[i];
                        break;
                }
        }
        memcpy(data, plaintext, len);
        len = wire_len - 4;
        aes_init(&aes, session->data_key);
        for (int i = 0; i < 4; i++) {
                put_be32(blocks + i * 16 + 12, session->counter + i);
                aes_encrypt(&aes, blocks + i * 16);
        }
        for (size_t i = 0; i < len; i++)
                data[i] ^= blocks[i];
        clear_secret(&aes, sizeof(aes));
        clear_secret(blocks, sizeof(blocks));
        put_be32(tag_data, session->peer_addr);
        put_be32(tag_data + 4, len);
        put_be32(tag_data + 8, session->counter);
        memcpy(tag_data + 12, data, len);
        if (blake2s(data + len, 4, tag_data, sizeof(tag_data), session->mac_key,
                    32))
                return -1;
        session->counter += 4;
        canguard_send_frame(session->peer_addr, data, wire_len);
        session->tx_frames++;
        return 0;
}

int canguard_send(unsigned port, const uint8_t *data, size_t len)
{
        struct session *session =
            port && port <= CANGUARD_PORTS ? &sessions[port - 1] : NULL;
        if (!session || session->state != SESSION_CONNECTED) {
                cli_printf("No ready connection on local port %u.\n", port);
                return -1;
        }
        if (!len || len > 60) {
                cli_printf("Message must contain 1-60 bytes.\n");
                return -1;
        }
        if (send_encrypted(session, data, len)) {
                cli_printf(
                    "Cannot encrypt message; reconnect and try again.\n");
                return -1;
        }
        cli_printf("Submitted %u bytes via port %u to 0x%08lx:%lu.\n",
                   (unsigned) len, port,
                   (unsigned long) (session->peer_addr & ~15u),
                   (unsigned long) (session->peer_addr & 15));
        return 0;
}

static int valid_keyshare(const uint8_t *data, size_t len)
{
        uint32_t base;

        if (len != 64 || (data[0] >> 4) != CANGUARD_VER || !(data[0] & 15)
            || data[1] || data[3] != CANGUARD_KEYSHARE)
                return 0;
        base = get_le32(data + 4);
        return base >= 0x100 && base <= 0x1ffffff0 && !(base & 15)
            && base != CANGUARD_NODE_ADDR;
}

/* Direction labels refer to the initiator (A) and responder (B), regardless
   of which role this Pico takes. The initiator nonce always comes first. */
static int derive_keys(struct session *session, const uint8_t *remote,
                       int initiator)
{
        uint8_t shared[32];
        uint8_t salt[16];
        uint8_t nonzero     = 0;
        uint8_t data_info[] = "v=0; d=B; p=data";
        uint8_t mac_info[]  = "v=0; d=B; p=sign";
        int err;

        c25519_smult(shared, remote + 32, private_key);
        for (int i = 0; i < 32; i++)
                nonzero |= shared[i];
        if (!nonzero) {
                clear_secret(shared, sizeof(shared));
                last_result = "invalid shared secret";
                return -1;
        }
        memcpy(salt, initiator ? session->nonce : remote + 8, 8);
        memcpy(salt + 8, initiator ? remote + 8 : session->nonce, 8);
        data_info[7] = mac_info[7] = initiator ? 'B' : 'A';
        err = hkdf_hmac_blake2s(session->data_key, 32, shared, 32, salt, 16,
                                data_info, sizeof(data_info) - 1);
        if (!err)
                err = hkdf_hmac_blake2s(session->mac_key, 32, shared, 32, salt,
                                        16, mac_info, sizeof(mac_info) - 1);
        data_info[7] = mac_info[7] = initiator ? 'A' : 'B';
        if (!err)
                err = hkdf_hmac_blake2s(session->recv_data_key, 32, shared, 32,
                                        salt, 16, data_info,
                                        sizeof(data_info) - 1);
        if (!err)
                err =
                    hkdf_hmac_blake2s(session->recv_mac_key, 32, shared, 32,
                                      salt, 16, mac_info, sizeof(mac_info) - 1);
        clear_secret(shared, sizeof(shared));
        clear_secret(salt, sizeof(salt));
        if (err)
                last_result = "key derivation failed";
        return err;
}

static void accept_session(const uint8_t *data, size_t len)
{
        struct session *session;
        uint8_t reply[64] = {0};
        uint32_t base;
        unsigned port = 0;

        if (!valid_keyshare(data, len)) {
                cli_printf("CANguard: invalid incoming KEYSHARE ignored.\n");
                return;
        }
        base = get_le32(data + 4);
        for (unsigned i = 0; i < CANGUARD_PORTS; i++) {
                if (sessions[i].state == SESSION_IDLE) {
                        if (!port)
                                port = i + 1;
                } else if (sessions[i].peer_base == base) {
                        cli_printf("CANguard: peer already assigned to local "
                                   "port %u.\n",
                                   i + 1);
                        return;
                }
        }
        if (!port) {
                cli_printf("CANguard: no free port for incoming connection.\n");
                return;
        }
        session = &sessions[port - 1];
        clear_session(session);
        session->peer_base = base;
        session->peer_addr = base + (data[0] & 15);
        attempts++;
        canguard_random_bytes(session->nonce, sizeof(session->nonce));
        if (derive_keys(session, data, 0)) {
                cli_printf("CANguard: incoming key derivation failed.\n");
                clear_session(session);
                return;
        }
        reply[0] = (CANGUARD_VER << 4) | port;
        reply[3] = CANGUARD_KEYSHARE;
        put_le32(reply + 4, CANGUARD_NODE_ADDR);
        memcpy(reply + 8, session->nonce, 8);
        memcpy(reply + 16, "Pico 2 W", 8);
        memcpy(reply + 32, public_key, 32);
        session->state     = SESSION_WAIT_CONFIRMATION;
        /* Arm the timeout after crypto and the UART write have completed. */
        session->deadline  = 0;
        session->rx_frames = 1;
        last_result        = "waiting for incoming confirmation";
        canguard_send_frame(session->peer_addr, reply, sizeof(reply));
        session->tx_frames++;
        cli_printf("CANguard: accepting 0x%08lx:%lu on local port %u.\n",
                   (unsigned long) base,
                   (unsigned long) (session->peer_addr & 15), port);
}

static void receive_encrypted(unsigned port, const uint8_t *data, size_t len,
                              uint64_t now)
{
        struct session *session = &sessions[port - 1];
        uint8_t tag_data[72]    = {0};
        uint8_t tag[4];
        uint8_t plaintext[60];
        uint8_t blocks[64] = {0};
        struct aes_ctx aes;
        uint32_t counter = session->recv_counter;
        unsigned limit   = session->state == SESSION_WAIT_CONFIRMATION
                             ? 0
                             : CANGUARD_SKIP_COUNTERS;
        uint8_t diff;

        if (len < 5 || len > 64)
                return;
        if (session->state == SESSION_WAIT_CONFIRMATION) {
                if (session->deadline && now >= session->deadline) {
                        last_result = "confirmation timeout";
                        clear_session(session);
                        return;
                }
                if (len != 12)
                        return;
        }
        len -= 4;
        put_be32(tag_data, CANGUARD_NODE_ADDR + port);
        put_be32(tag_data + 4, len);
        memcpy(tag_data + 12, data, len);
        for (unsigned skipped = 0;; skipped++) {
                if (counter > UINT32_MAX - 4)
                        return;
                put_be32(tag_data + 8, counter);
                if (blake2s(tag, 4, tag_data, sizeof(tag_data),
                            session->recv_mac_key, 32))
                        return;
                diff = 0;
                for (int i = 0; i < 4; i++)
                        diff |= tag[i] ^ data[len + i];
                if (!diff)
                        break;
                if (skipped == limit) {
                        cli_printf("CANguard: invalid MAC on local port %u.\n",
                                   port);
                        return;
                }
                counter += 4;
        }
        aes_init(&aes, session->recv_data_key);
        for (int i = 0; i < 4; i++) {
                put_be32(blocks + i * 16 + 12, counter + i);
                aes_encrypt(&aes, blocks + i * 16);
        }
        for (size_t i = 0; i < len; i++)
                plaintext[i] = data[i] ^ blocks[i];
        clear_secret(&aes, sizeof(aes));
        clear_secret(blocks, sizeof(blocks));
        session->recv_counter = counter + 4;
        session->rx_frames++;
        if (session->state == SESSION_WAIT_CONFIRMATION) {
                session->state           = SESSION_CONNECTED;
                session->connected_since = now;
                session->deadline        = 0;
                completed++;
                last_result = "incoming connection established";
                cli_printf(
                    "CANguard: local port %u ready (confirmation verified).\n",
                    port);
        } else {
                cli_printf(
                    "CANguard RX port %u from 0x%08lx: %u bytes\n  data:", port,
                    (unsigned long) session->peer_addr, (unsigned) len);
                for (size_t i = 0; i < len; i++)
                        cli_printf(" %02x", plaintext[i]);
                cli_printf("\n");
        }
        clear_secret(plaintext, sizeof(plaintext));
}

void canguard_receive(uint32_t id, const uint8_t *data, size_t len,
                      uint64_t now)
{
        struct session *session;
        unsigned port;
        uint8_t confirmation[8];

        if (id == CANGUARD_NODE_ADDR) {
                if (len >= 4 && data[3] == CANGUARD_KEYSHARE) {
                        accept_session(data, len);
                        return;
                }
                if (len != 20 || (data[0] >> 4) != CANGUARD_VER || data[1]
                    || data[3] != CANGUARD_LINKSTOP)
                        return;
                port = data[0] & 15;
                if (!port)
                        return;
                session = &sessions[port - 1];
                /* Match ESP's currently unauthenticated LINKSTOP. */
                if (session->peer_addr
                    && get_le32(data + 4) == session->peer_base)
                {
                        cli_printf("CANguard: peer closed local port %u.\n",
                                   port);
                        last_result = "closed by peer";
                        clear_session(session);
                }
                return;
        }
        if (id <= CANGUARD_NODE_ADDR
            || id > CANGUARD_NODE_ADDR + CANGUARD_PORTS)
                return;
        port    = id - CANGUARD_NODE_ADDR;
        session = &sessions[port - 1];
        if (session->state == SESSION_WAIT_CONFIRMATION
            || session->state == SESSION_CONNECTED
            || session->state == SESSION_CONFIRMING)
        {
                receive_encrypted(port, data, len, now);
                return;
        }
        if (session->state != SESSION_WAIT_KEYSHARE)
                return;
        if (now >= session->deadline) {
                cli_printf("CANguard: late KEYSHARE ignored\n");
                last_result = "late KEYSHARE";
                clear_session(session);
                return;
        }
        if (len != 64 || (data[0] >> 4) != CANGUARD_VER || !(data[0] & 15)
            || data[1] != 0 || data[3] != CANGUARD_KEYSHARE
            || get_le32(data + 4) != session->peer_base)
        {
                cli_printf("CANguard: invalid KEYSHARE reply ignored\n");
                return;
        }
        if (derive_keys(session, data, 1)) {
                cli_printf("CANguard: key derivation failed.\n");
                clear_session(session);
                return;
        }
        /* Replies arrive on our local port; sends use the peer's port. */
        session->peer_addr       = session->peer_base + (data[0] & 15);
        session->connected_since = now;
        session->rx_frames++;
        canguard_random_bytes(confirmation, sizeof(confirmation));
        if (send_encrypted(session, confirmation, sizeof(confirmation))) {
                cli_printf("CANguard: confirmation encoding failed\n");
                last_result = "confirmation encoding failed";
                clear_session(session);
                return;
        }
        cli_printf("CANguard: confirmation submitted to 0x%08lx\n",
                   (unsigned long) session->peer_addr);
        session->state    = SESSION_CONFIRMING;
        /* Arm the gap on the next poll, after the scalar multiplication. */
        session->deadline = 0;
}

static void poll_session(unsigned port, uint64_t now)
{
        struct session *session = &sessions[port - 1];

        if (session->state == SESSION_IDLE
            || session->state == SESSION_CONNECTED)
                return;
        if (!session->deadline) {
                session->deadline = now
                                  + (session->state == SESSION_WAIT_CONFIRMATION
                                         ? REPLY_TIMEOUT_US
                                         : SEND_GAP_US);
                return;
        }
        if (now < session->deadline)
                return;
        if (session->state == SESSION_WAIT_CONFIRMATION) {
                cli_printf("CANguard: confirmation timeout on port %u.\n",
                           port);
                last_result = "confirmation timeout";
                clear_session(session);
                return;
        }
        if (session->state == SESSION_WAIT_KEYSHARE) {
                cli_printf("CANguard: port %u KEYSHARE timeout; enter "
                           "reconnect %u to retry\n",
                           port, port);
                last_result = "KEYSHARE timeout";
                clear_session(session);
                return;
        }
        session->state = SESSION_CONNECTED;
        completed++;
        last_result = "confirmation submitted (delivery unconfirmed)";
        cli_printf("CANguard: local port %u ready; use send %u <message>.\n",
                   port, port);
}

void canguard_poll(uint64_t now)
{
        for (unsigned port = 1; port <= CANGUARD_PORTS; port++)
                poll_session(port, now);
}

void canguard_get_status(unsigned port, struct canguard_status *status)
{
        const struct session *session;
        static const char *states[] = {"none", "Connecting", "Confirming",
                                       "Ready", "Awaiting confirmation"};

        memset(status, 0, sizeof(*status));
        status->state       = "none";
        status->last_result = last_result;
        if (!port || port > CANGUARD_PORTS)
                return;
        session             = &sessions[port - 1];
        status->state       = states[session->state];
        status->last_result = last_result;
        status->local_addr =
            session->state == SESSION_IDLE ? 0 : CANGUARD_NODE_ADDR + port;
        status->peer_addr       = session->peer_addr;
        status->peer_base       = session->peer_base;
        status->attempts        = attempts;
        status->completed       = completed;
        status->connected_since = session->connected_since;
        status->rx_frames       = session->rx_frames;
        status->tx_frames       = session->tx_frames;
}
