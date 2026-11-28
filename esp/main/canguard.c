/* CANguard layer for the ESP32-C5.
   Copyright (c) 2026 bellrise */

#include "shared.h"
#include <aes/esp_aes.h>
#include <blake2.h>
#include <bootloader_random.h>
#include <esp_log.h>
#include <esp_random.h>
#include <esp_timer.h>
#include <monocypher.h>
#include <string.h>

#define TAG           "CANguard"
#define REPLY_TIMEOUT 500

#define BASE_ADDR(ADDR) ((ADDR) & ~0xf)

static int valid_base_addr(uint32_t addr)
{
        return addr >= 0x100 && addr <= 0x1ffffff0 && !(addr & 0xf);
}

static void put_be32(uint8_t *out, uint32_t value)
{
        for (int i = 0; i < 4; i++)
                out[i] = value >> (24 - i * 8);
}

static uint32_t get_be32(const uint8_t *in)
{
        return ((uint32_t) in[0] << 24) | ((uint32_t) in[1] << 16)
             | ((uint32_t) in[2] << 8) | in[3];
}

int canguard_send(struct canguard_interface *self, struct can_frame *frame)
{
        if (!frame || frame->len < 1 || frame->len > 60
            || frame->id > 0x1fffffff)
        {
                return ESP_ERR_INVALID_ARG;
        }

        for (unsigned port = 1; port <= 15; port++) {
                if (self->slots[port - 1] != SLOT_LINK)
                        continue;
                if (frame->id == self->sessions[port - 1].peer_addr
                    || frame->id
                           == BASE_ADDR(self->sessions[port - 1].peer_addr))
                        return canguard_send_on_port(self, port, frame);
        }

        return ESP_ERR_INVALID_STATE;
}

int canguard_send_on_port(struct canguard_interface *self, unsigned port,
                          struct can_frame *frame)
{
        struct canguard_session *session;
        struct can_frame msg;
        esp_aes_context aes;
        uint8_t nonce_counter[16];
        uint8_t stream_block[16];
        size_t offset;
        uint8_t tag_data[72];
        uint32_t len;
        int err;

        if (!frame || frame->len < 1 || frame->len > 60 || !port || port > 15)
                return ESP_ERR_INVALID_ARG;
        if (self->slots[port - 1] != SLOT_LINK)
                return ESP_ERR_INVALID_STATE;
        session = &self->sessions[port - 1];
        if (session->send_counter > UINT32_MAX - 4)
                return ESP_ERR_INVALID_STATE;

        /* Pad before encryption to keep the tag at the end of the CAN-FD
           payload. The wire format does not carry the original length. */

        memset(&msg, 0, sizeof(msg));
        msg.id  = session->peer_addr;
        msg.len = twaifd_dlc2len(twaifd_len2dlc(frame->len + 4));
        len     = msg.len - 4;
        memcpy(msg.msg, frame->msg, frame->len);

        memset(nonce_counter, 0, sizeof(nonce_counter));
        memset(stream_block, 0, sizeof(stream_block));
        offset = 0;
        put_be32(nonce_counter + 12, session->send_counter);
        esp_aes_init(&aes);
        err = esp_aes_setkey(&aes, session->send_dkey, 256);
        if (!err)
                err = esp_aes_crypt_ctr(&aes, len, &offset, nonce_counter,
                                        stream_block, msg.msg, msg.msg);
        esp_aes_free(&aes);
        if (err)
                return ESP_FAIL;

        memset(tag_data, 0, sizeof(tag_data));
        put_be32(tag_data, msg.id);
        put_be32(tag_data + 4, len);
        put_be32(tag_data + 8, session->send_counter);
        memcpy(tag_data + 12, msg.msg, len);

        err = blake2s(msg.msg + len, 4, tag_data, 72, session->send_mkey, 32);
        if (err)
                return ESP_FAIL;

        /* Reserve these counters before submitting the encrypted frame. */
        session->send_counter += 4;

        err = canfd_raw_send(self->program, &msg);
        if (!err)
                self->info[port - 1].tx_frames++;

        return err;
}

static int validate_keyshare(const struct can_frame *msg)
{
        struct canguard_keyshare ks;

        if (msg->len != sizeof(ks))
                return ESP_ERR_INVALID_SIZE;
        memcpy(&ks, msg->msg, sizeof(ks));
        if ((ks.ver_port >> 4) != CANGUARD_VER)
                return ESP_ERR_INVALID_VERSION;
        if (ks.frame_type != CANGUARD_KEYSHARE || !(ks.ver_port & 0xf)
            || !valid_base_addr(ks.addr))
                return ESP_ERR_INVALID_RESPONSE;
        /* Signature exchange is not implemented by this endpoint yet. */
        if (ks.flags)
                return ESP_ERR_NOT_SUPPORTED;
        return ESP_OK;
}

static int canguard_recv_raw_on_port(struct canguard_interface *self,
                                     struct can_frame *frame, uint32_t port,
                                     int timeout_ms)
{
        assert(port < 16);

        while (1) {
                if (xQueueReceive(self->program->canguard_recv_queue[port],
                                  frame,
                                  timeout_ms == -1 ? portMAX_DELAY
                                                   : pdMS_TO_TICKS(timeout_ms)))
                {
                        return 0;
                }

                /* If timeout_ms is not -1, it means we reached the timeout. */
                if (timeout_ms != -1)
                        return ESP_ERR_TIMEOUT;
        }
}

static int canguard_recv_raw_from(struct canguard_interface *self,
                                  struct can_frame *frame, uint32_t peer,
                                  int timeout_ms)
{
        for (int i = 0; i < 15; i++) {
                if (self->slots[i] != SLOT_LINK)
                        continue;
                if (peer == self->sessions[i].peer_addr
                    || peer == BASE_ADDR(self->sessions[i].peer_addr))
                        return canguard_recv_raw_on_port(self, frame, i + 1,
                                                         timeout_ms);
        }

        return ESP_ERR_INVALID_STATE;
}

static int decrypt_frame(struct canguard_interface *self,
                         struct can_frame *frame)
{
        struct canguard_session *session;
        esp_aes_context aes;
        uint8_t tag_data[72];
        uint8_t tag[4];
        uint8_t nonce_counter[16];
        uint8_t stream_block[16];
        size_t offset;
        uint32_t port;
        uint32_t counter;
        uint32_t len;
        int err;

        if (frame->len < 5 || frame->len > 64)
                return ESP_ERR_INVALID_SIZE;
        if (frame->id <= self->node.addr || frame->id > self->node.addr + 15)
                return ESP_ERR_INVALID_ARG;
        port = frame->id - self->node.addr;
        if (self->slots[port - 1] != SLOT_LINK)
                return ESP_ERR_INVALID_STATE;

        session = &self->sessions[port - 1];
        len     = frame->len - 4;

        ESP_LOGI(TAG, "Encrypted message from 0x%x of length %d with:",
                 session->peer_addr, frame->len);
        ESP_LOG_BUFFER_HEX(TAG, frame->msg, frame->len);

        memset(tag_data, 0, sizeof(tag_data));
        put_be32(tag_data, frame->id);
        put_be32(tag_data + 4, len);
        memcpy(tag_data + 12, frame->msg, len);

        /* Search forward after packet loss, but only commit a counter after
           authentication. Rejected frames must not move the receive window. */
        counter = session->recv_counter;
        for (int skipped = 0; skipped <= CANGUARD_SKIP_COUNTERS; skipped++) {
                if (counter > UINT32_MAX - 4)
                        return ESP_ERR_INVALID_STATE;
                put_be32(tag_data + 8, counter);
                err = blake2s(tag, sizeof(tag), tag_data, sizeof(tag_data),
                              session->recv_mkey, 32);
                if (err)
                        return ESP_FAIL;
                if (!memcmp(tag, frame->msg + len, sizeof(tag)))
                        break;
                if (skipped == CANGUARD_SKIP_COUNTERS)
                        return ESP_ERR_INVALID_MAC;
                counter += 4;
        }

        memset(nonce_counter, 0, sizeof(nonce_counter));
        memset(stream_block, 0, sizeof(stream_block));
        offset = 0;
        put_be32(nonce_counter + 12, counter);

        esp_aes_init(&aes);
        err = esp_aes_setkey(&aes, session->recv_dkey, 256);
        if (err) {
                esp_aes_free(&aes);
                return ESP_FAIL;
        }

        err = esp_aes_crypt_ctr(&aes, len, &offset, nonce_counter, stream_block,
                                frame->msg, frame->msg);
        esp_aes_free(&aes);
        if (err)
                return ESP_FAIL;

        memset(frame->msg + len, 0, sizeof(frame->msg) - len);
        frame->len            = len;
        frame->id             = session->peer_addr;
        session->recv_counter = counter + 4;
        self->info[port - 1].rx_frames++;

        return 0;
}

int canguard_recv_from(struct canguard_interface *self, struct can_frame *frame,
                       uint32_t peer, int timeout_ms)
{
        struct can_frame msg;
        int err;

        if (!frame || timeout_ms < -1)
                return ESP_ERR_INVALID_ARG;
        err = canguard_recv_raw_from(self, &msg, peer, timeout_ms);
        if (err)
                return err;
        err = decrypt_frame(self, &msg);
        if (err)
                return err;
        *frame = msg;

        return 0;
}

int canguard_recv_any(struct canguard_interface *self, struct can_frame *frame)
{
        struct can_frame msg;
        int err;

        assert(frame);
        for (int i = 1; i < 16; i++) {
                while (xQueueReceive(self->program->canguard_recv_queue[i],
                                     &msg, 0))
                {
                        err = decrypt_frame(self, &msg);
                        if (err) {
                                ESP_LOGW(TAG, "Dropped frame on port %d: %s", i,
                                         esp_err_to_name(err));
                                continue;
                        }
                        *frame = msg;
                        return 1;
                }
        }
        return 0;
}

static void fill_keyshare_data(struct canguard_interface *self,
                               struct canguard_session *session, uint8_t *buf,
                               uint32_t local_port, uint8_t *nonce)
{
        struct canguard_keyshare ks;

        memset(&ks, 0, sizeof(ks));
        ks.ver_port   = (CANGUARD_VER << 4) | (local_port & 0xf);
        ks.frame_type = CANGUARD_KEYSHARE;
        ks.addr       = self->node.addr;
        memcpy(ks.name, self->node.name, 16);
        memcpy(ks.pkey, self->node.pub, 32);
        memcpy(ks.nonce, nonce, 8);
        memcpy(buf, &ks, 64);
}

static struct canguard_session *alloc_session(struct canguard_interface *self,
                                              int *local_port)
{
        for (int i = 0; i < 15; i++) {
                if (self->slots[i] == SLOT_FREE) {
                        *local_port    = i + 1;
                        self->slots[i] = SLOT_LINK;
                        return &self->sessions[i];
                }
        }

        return NULL;
}

/* Info strings like in CANguard/4: Deriving session keys */
#define TAG_DKEY_TO_INIT   "v=0; d=A; p=data"
#define TAG_DKEY_TO_DEVICE "v=0; d=B; p=data"
#define TAG_MKEY_TO_INIT   "v=0; d=A; p=sign"
#define TAG_MKEY_TO_DEVICE "v=0; d=B; p=sign"

static int make_session_keys(struct canguard_interface *self,
                             struct canguard_session *con, uint8_t peer_pub[32],
                             uint8_t remote_nonce[8], uint8_t local_nonce[8],
                             int is_init)
{
        const char *send_dkey_info;
        const char *recv_dkey_info;
        const char *send_mkey_info;
        const char *recv_mkey_info;
        uint8_t ecdh_key[32];
        uint8_t nonce[16];
        uint8_t byte;

        /* Put the initiator's bytes first, as specified in CANguard/4. */
        memcpy(nonce, is_init ? local_nonce : remote_nonce, 8);
        memcpy(nonce + 8, is_init ? remote_nonce : local_nonce, 8);

        /* X25519 key exchange. */
        crypto_x25519(ecdh_key, self->node.key, peer_pub);

        /* RFC 7748/6.1 specifies that we need to check if the resulting ECDH
           key is all zeroes, after an attack. */

        byte = 0;
        for (int i = 0; i < 32; i++)
                byte |= ecdh_key[i];

        if (byte == 0)
                return ESP_ERR_INVALID_ARG;

        send_dkey_info = is_init ? TAG_DKEY_TO_DEVICE : TAG_DKEY_TO_INIT;
        recv_dkey_info = is_init ? TAG_DKEY_TO_INIT : TAG_DKEY_TO_DEVICE;
        send_mkey_info = is_init ? TAG_MKEY_TO_DEVICE : TAG_MKEY_TO_INIT;
        recv_mkey_info = is_init ? TAG_MKEY_TO_INIT : TAG_MKEY_TO_DEVICE;

        hkdf_hmac_blake2s(con->send_dkey, 32, ecdh_key, 32, nonce, 16,
                          (uint8_t *) send_dkey_info,
                          strlen((char *) send_dkey_info));

        hkdf_hmac_blake2s(con->recv_dkey, 32, ecdh_key, 32, nonce, 16,
                          (uint8_t *) recv_dkey_info,
                          strlen((char *) recv_dkey_info));

        hkdf_hmac_blake2s(con->send_mkey, 32, ecdh_key, 32, nonce, 16,
                          (uint8_t *) send_mkey_info,
                          strlen((char *) send_mkey_info));

        hkdf_hmac_blake2s(con->recv_mkey, 32, ecdh_key, 32, nonce, 16,
                          (uint8_t *) recv_mkey_info,
                          strlen((char *) recv_mkey_info));

        ESP_LOGI(TAG, "session ecdh:");
        ESP_LOG_BUFFER_HEX_LEVEL(TAG, ecdh_key, 32, ESP_LOG_INFO);

        return 0;
}

static void free_session(struct canguard_interface *self, uint32_t port)
{
        assert(port >= 1 && port <= 15);
        memset(&self->sessions[port - 1], 0, sizeof(struct canguard_session));
        self->slots[port - 1]                = SLOT_FREE;
        self->info[port - 1].connected_since = 0;
        self->info[port - 1].rx_frames       = 0;
        self->info[port - 1].tx_frames       = 0;
        xQueueReset(self->program->canguard_recv_queue[port]);
}

int canguard_keyshare(struct canguard_interface *self, uint32_t peer)
{
        struct canguard_session *session;
        struct canguard_keyshare *remote_ks;
        struct can_frame msg;
        uint8_t local_nonce[8];
        int local_port;
        int remote_port;
        int err;

        if (!valid_base_addr(peer) || peer == self->node.addr)
                return ESP_ERR_INVALID_ARG;

        session = alloc_session(self, &local_port);
        if (!session)
                return ESP_ERR_NOT_ALLOWED;

        memset(&self->info[local_port - 1], 0, sizeof(self->info[0]));
        self->info[local_port - 1].peer_base = peer;
        memset(session, 0, sizeof(struct canguard_session));
        session->peer_addr = peer;

        /* Create initial keyshare frame and send it to the peer. */
        esp_fill_random(local_nonce, 8);
        fill_keyshare_data(self, session, msg.msg, local_port, local_nonce);
        msg.id  = peer;
        msg.len = 64;
        err     = canfd_raw_send(self->program, &msg);
        if (err) {
                free_session(self, local_port);
                return err;
        }

        ESP_LOGI(TAG, "Sent KEYSHARE to 0x%x, waiting for reply on port %d",
                 peer, local_port);

        /* Wait for the peer KEYSHARE reply. */
        err = canguard_recv_raw_on_port(self, &msg, local_port, REPLY_TIMEOUT);
        if (err) {
                ESP_LOGE(TAG,
                         "Timed-out when waiting for KEYSHARE reply from 0x%x",
                         peer);
                free_session(self, local_port);
                return err;
        }

        err = validate_keyshare(&msg);
        if (err) {
                free_session(self, local_port);
                return err;
        }
        remote_ks = (struct canguard_keyshare *) msg.msg;

        if ((remote_ks->ver_port >> 4) != CANGUARD_VER) {
                ESP_LOGE(TAG, "Invalid version in KEYSHARE header: %d",
                         remote_ks->ver_port >> 4);
                free_session(self, local_port);
                return ESP_ERR_INVALID_VERSION;
        }

        if (remote_ks->addr != peer) {
                ESP_LOGE(TAG,
                         "Received KEYSHARE reply from wrong peer address 0x%d",
                         remote_ks->addr);
                free_session(self, local_port);
                return ESP_ERR_INVALID_RESPONSE;
        }

        ESP_LOGI(TAG,
                 "Peer 0x%x replied, send port %d; peer name "
                 "'%.16s' with public key:",
                 remote_ks->addr, remote_ks->ver_port & 0xf, remote_ks->name);
        ESP_LOG_BUFFER_HEX(TAG, remote_ks->pkey, 32);

        remote_port           = remote_ks->ver_port & 0xf;
        session->peer_addr    = remote_ks->addr + remote_port;
        session->recv_counter = 0;
        session->send_counter = 0;

        if (make_session_keys(self, session, remote_ks->pkey, remote_ks->nonce,
                              local_nonce, true))
        {
                free_session(self, local_port);
                return ESP_ERR_INVALID_STATE;
        }

        /* We can reuse msg to send the confirmation reply . */

        esp_fill_random(msg.msg, 8);
        msg.id  = session->peer_addr;
        msg.len = 8;
        err     = canguard_send_on_port(self, local_port, &msg);
        if (err) {
                free_session(self, local_port);
                return err;
        }

        self->info[local_port - 1].connected_since = esp_timer_get_time();

        ESP_LOGI(TAG, "Link established 0x%x:%d <-> 0x%x:%d", self->node.addr,
                 local_port, peer, remote_port);

        return 0;
}

static int compute_linkstop_mac(uint8_t tag[4], uint32_t destination,
                                const uint8_t payload[16],
                                const uint8_t key[32])
{
        uint8_t authenticated[20];
        put_be32(authenticated, destination);
        memcpy(authenticated + 4, payload, 16);
        return blake2s(tag, 4, authenticated, sizeof(authenticated), key, 32);
}

int canguard_disconnect(struct canguard_interface *self, unsigned port)
{
        struct canguard_linkstop stop = {0};
        struct can_frame frame        = {0};
        uint32_t peer;
        int err;

        /* Release the local session only after successfully submitting
           LINKSTOP. */

        if (!port || port > 15)
                return ESP_ERR_INVALID_ARG;
        if (self->slots[port - 1] != SLOT_LINK
            || !self->info[port - 1].connected_since)
                return ESP_ERR_INVALID_STATE;

        peer            = self->sessions[port - 1].peer_addr;
        stop.ver_port   = (CANGUARD_VER << 4) | (peer & 15);
        stop.frame_type = CANGUARD_LINKSTOP;
        put_be32((uint8_t *) &stop.addr, self->node.addr);
        stop.reason = CANGUARD_END;
        err = compute_linkstop_mac(stop.mac, BASE_ADDR(peer), (uint8_t *) &stop,
                                   self->sessions[port - 1].send_mkey);
        if (err)
                return ESP_FAIL;
        frame.id  = BASE_ADDR(peer);
        frame.len = sizeof(stop);
        memcpy(frame.msg, &stop, sizeof(stop));
        err = canfd_raw_send(self->program, &frame);
        if (!err)
                free_session(self, port);

        return err;
}

static int handle_linkstop(struct canguard_interface *self,
                           const struct can_frame *msg)
{
        struct canguard_linkstop stop;
        const struct canguard_session *session;
        uint8_t tag[4];
        uint32_t peer;
        unsigned local_port;
        int err;

        /* Authenticate a received stop before releasing its local session. */

        if (msg->len != sizeof(stop) || msg->id != self->node.addr)
                return ESP_ERR_INVALID_RESPONSE;

        memcpy(&stop, msg->msg, sizeof(stop));
        peer       = get_be32(msg->msg + 4);
        local_port = stop.ver_port & 0xf;

        if (!local_port || !valid_base_addr(peer))
                return ESP_ERR_INVALID_RESPONSE;
        if (stop.flags)
                return ESP_ERR_NOT_SUPPORTED;
        if (self->slots[local_port - 1] != SLOT_LINK
            || !self->info[local_port - 1].connected_since)
                return ESP_ERR_INVALID_STATE;

        session = &self->sessions[local_port - 1];

        if (BASE_ADDR(session->peer_addr) != peer)
                return ESP_ERR_INVALID_RESPONSE;

        err = compute_linkstop_mac(tag, msg->id, msg->msg, session->recv_mkey);
        if (err || memcmp(tag, stop.mac, sizeof(tag)))
                return ESP_ERR_INVALID_MAC;

        ESP_LOGI(TAG, "Peer 0x%x disconnected with reason %d", peer,
                 stop.reason);
        free_session(self, local_port);

        return 0;
}

int canguard_reconnect(struct canguard_interface *self, unsigned port)
{
        uint32_t peer;
        int err;

        if (!port || port > 15)
                return ESP_ERR_INVALID_ARG;
        peer = self->info[port - 1].peer_base;
        if (!peer)
                return ESP_ERR_INVALID_STATE;
        if (self->slots[port - 1] != SLOT_FREE) {
                err = canguard_disconnect(self, port);
                if (err)
                        return err;
        }

        return canguard_keyshare(self, peer);
}

static int canguard_accept(struct canguard_interface *self,
                           struct canguard_keyshare *remote_ks)
{
        struct canguard_session *session;
        uint8_t local_nonce[8];
        struct can_frame msg;
        int local_port;
        int remote_port;
        int err;

        session = alloc_session(self, &local_port);
        if (!session)
                return ESP_ERR_NOT_ALLOWED;

        ESP_LOGI(TAG,
                 "Peer 0x%x is connecting, allocated port %d; peer name "
                 "'%.16s' with public key:",
                 remote_ks->addr, local_port, remote_ks->name);
        ESP_LOG_BUFFER_HEX(TAG, remote_ks->pkey, 32);

        memset(&self->info[local_port - 1], 0, sizeof(self->info[0]));
        self->info[local_port - 1].peer_base = remote_ks->addr;

        /* Configure session with remote data and create session keys. */

        remote_port           = remote_ks->ver_port & 0xf;
        session->peer_addr    = remote_ks->addr + remote_port;
        session->recv_counter = 0;
        session->send_counter = 0;

        esp_fill_random(local_nonce, 8);
        if (make_session_keys(self, session, remote_ks->pkey, remote_ks->nonce,
                              local_nonce, false))
        {
                free_session(self, local_port);
                return ESP_ERR_INVALID_STATE;
        }

        /* We can reuse msg here for the reply. */

        fill_keyshare_data(self, session, msg.msg, local_port, local_nonce);
        msg.id  = session->peer_addr;
        msg.len = 64;
        err     = canfd_raw_send(self->program, &msg);
        if (err) {
                free_session(self, local_port);
                return err;
        }

        ESP_LOGI(TAG,
                 "Sent KEYSHARE as reply to 0x%x, waiting for reply on port %d",
                 session->peer_addr, local_port);

        /* A reconnect may reuse a peer address held by an older session.
           Wait on the port allocated for this handshake, not a peer lookup. */
        err = canguard_recv_raw_on_port(self, &msg, local_port, REPLY_TIMEOUT);
        if (!err)
                err = decrypt_frame(self, &msg);
        if (err) {
                ESP_LOGE(TAG, "Confirmation from 0x%x failed: %s",
                         session->peer_addr, esp_err_to_name(err));
                free_session(self, local_port);
                return err;
        }

        self->info[local_port - 1].connected_since = esp_timer_get_time();

        ESP_LOGI(TAG, "Link established 0x%x:%d <-> 0x%x:%d", self->node.addr,
                 local_port, session->peer_addr & ~(0xf), remote_port);

        return 0;
}

static int canguard_ingest(struct canguard_interface *self,
                           struct can_frame *msg)
{
        int err;

        if (msg->len < 4 || msg->len > 64)
                return ESP_ERR_INVALID_SIZE;
        if ((msg->msg[0] >> 4) != CANGUARD_VER)
                return ESP_ERR_INVALID_VERSION;
        if (msg->msg[3] == CANGUARD_KEYSHARE) {
                err = validate_keyshare(msg);
                if (err)
                        return err;
                return canguard_accept(self,
                                       (struct canguard_keyshare *) msg->msg);
        }
        if (msg->msg[3] == CANGUARD_LINKSTOP) {
                if (msg->len != sizeof(struct canguard_linkstop))
                        return ESP_ERR_INVALID_SIZE;
                return handle_linkstop(self, msg);
        }
        return ESP_ERR_NOT_SUPPORTED;
}

void canguard_consume_control_message(struct program *self)
{
        struct can_frame msg;
        if (xQueueReceive(self->canguard_recv_queue[0], &msg, 0)) {
                int err = canguard_ingest(&self->canguard_iface, &msg);
                if (err)
                        ESP_LOGW(TAG, "Control message failed: %s",
                                 esp_err_to_name(err));
        }
}

extern const uint8_t esp_key_start[] asm("_binary_esp_key_start");
extern const uint8_t esp_key_end[] asm("_binary_esp_key_end");

int setup_canguard(struct canguard_interface *self, struct program *program,
                   uint32_t base_addr)
{
        if (!valid_base_addr(base_addr))
                return ESP_ERR_INVALID_ARG;
        memset(self, 0, sizeof(*self));

        /* The private node key comes from the esp.key file by EMBED_FILES. */
        if (esp_key_end - esp_key_start != 32)
                return ESP_ERR_INVALID_SIZE;
        memcpy(self->node.key, esp_key_start, 32);
        crypto_x25519_public_key(self->node.pub, self->node.key);
        memcpy(self->node.name, "ESP32-C5", 8);
        self->node.addr = base_addr;
        self->program   = program;

        ESP_LOGI(TAG,
                 "Started at base address 0x%x, name '%.16s' with public key:",
                 base_addr, self->node.name);
        ESP_LOG_BUFFER_HEX(TAG, self->node.pub, 32);

        return 0;
}
