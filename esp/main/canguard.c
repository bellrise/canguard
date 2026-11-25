/* CANguard layer for the ESP32-C5.
   Copyright (c) 2026 bellrise */

#include "shared.h"
#include <bootloader_random.h>
#include <c25519.h>
#include <esp_log.h>
#include <esp_random.h>
#include <string.h>

#define TAG "CANguard"

#define BASE_ADDR(ADDR) ((ADDR) & ~0xf)

int canguard_send(struct canguard_interface *self, struct can_frame *frame)
{
        return ESP_ERR_NOT_ALLOWED;
}

static int canguard_recv_on_port(struct canguard_interface *self,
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

int canguard_recv_from(struct canguard_interface *self, struct can_frame *frame,
                       uint32_t peer, int timeout_ms)
{
        for (int i = 0; i < 15; i++) {
                if (self->slots[i] != SLOT_LINK)
                        continue;
                if (peer == BASE_ADDR(self->sessions[i].peer_addr))
                        return canguard_recv_on_port(self, frame, i + 1,
                                                     timeout_ms);
        }

        return ESP_ERR_INVALID_STATE;
}

int canguard_recv_any(struct canguard_interface *self, struct can_frame *frame)
{
        for (int i = 1; i < 16; i++) {
                if (xQueueReceive(self->program->canguard_recv_queue[i], frame,
                                  0))
                        return 1;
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
        c25519_smult(ecdh_key, peer_pub, self->node.key);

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

        ESP_LOGD(TAG, "session ecdh:");
        ESP_LOG_BUFFER_HEX_LEVEL(TAG, ecdh_key, 32, ESP_LOG_DEBUG);

        return 0;
}

static void free_session(struct canguard_interface *self, uint32_t slot)
{
        memset(&self->sessions[slot], 0, sizeof(struct canguard_session));
        self->slots[slot] = SLOT_FREE;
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

        session = alloc_session(self, &local_port);
        if (!session)
                return ESP_ERR_NOT_ALLOWED;

        memset(session, 0, sizeof(struct canguard_session));
        session->peer_addr = peer;

        /* Create initial keyshare frame and send it to the peer. */
        esp_fill_random(local_nonce, 8);
        fill_keyshare_data(self, session, msg.msg, local_port, local_nonce);
        msg.id  = peer;
        msg.len = 64;
        canfd_raw_send(self->program, &msg, -1);

        ESP_LOGI(TAG, "Sent KEYSHARE to 0x%x, waiting for reply on port %d",
                 peer, local_port);

        /* Wait for reply for a max of 100ms. */
        err = canguard_recv_on_port(self, &msg, local_port, 100);
        if (err) {
                ESP_LOGE(TAG,
                         "Timed-out when waiting for KEYSHARE reply from 0x%x",
                         peer);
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
        canguard_send(self, &msg);

        ESP_LOGI(TAG, "Link established 0x%x:%d <-> 0x%x:%d", self->node.addr,
                 local_port, peer, remote_port);

        return 0;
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
        canfd_raw_send(self->program, &msg, -1);

        ESP_LOGI(TAG,
                 "Sent KEYSHARE as reply to 0x%x, waiting for reply on port %d",
                 session->peer_addr, local_port);

        err = canguard_recv_on_port(self, &msg, local_port, 100);
        if (err) {
                ESP_LOGE(TAG,
                         "Timed-out when waiting for KEYSHARE reply from 0x%x",
                         session->peer_addr);
                free_session(self, local_port);
                return err;
        }

        /* TODO: validate MAC in order to confirm session. */

        ESP_LOGI(TAG, "Link established 0x%x:%d <-> 0x%x:%d", self->node.addr,
                 local_port, session->peer_addr & ~(0xf), remote_port);

        return 0;
}

static int canguard_linkstop(struct canguard_interface *self,
                             struct can_frame *msg)
{
        struct canguard_linkstop *ls;
        int local_port;

        ls         = (struct canguard_linkstop *) msg->msg;
        local_port = (msg->id & 0xf);

        if (self->slots[local_port] == SLOT_FREE) {
                ESP_LOGD(TAG, "Peer 0x%x tried to stop link on empty slot %d",
                         ls->addr, local_port);
                return 0;
        }

        ESP_LOGI(TAG, "Peer 0x%x disconnected because with reason %d", ls->addr,
                 ls->reason);

        /* TODO: validate MAC and return ESP_ERR_INVALID_MAC on failure. only
           close session if MAC is good  */

        free_session(self, local_port);
        return 0;
}

static int canguard_ingest(struct canguard_interface *self,
                           struct can_frame *msg)
{
        struct canguard_keyshare *remote_ks;

        remote_ks = (struct canguard_keyshare *) msg->msg;

        if ((remote_ks->ver_port >> 4) != CANGUARD_VER) {
                ESP_LOGE(TAG, "Invalid version in KEYSHARE header: %d",
                         remote_ks->ver_port >> 4);
                return ESP_ERR_INVALID_VERSION;
        }

        /* Someone either wants to connect or close the connection. */

        if (remote_ks->frame_type == CANGUARD_KEYSHARE)
                return canguard_accept(self, remote_ks);
        if (remote_ks->frame_type == CANGUARD_LINKSTOP)
                return canguard_linkstop(self, msg);

        return 0;
}

void canguard_consume_control_message(struct program *self)
{
        struct can_frame msg;
        if (xQueueReceive(self->canguard_recv_queue[0], &msg, 0))
                canguard_ingest(&self->canguard_iface, &msg);
}

extern const uint8_t esp_key_start[] asm("_binary_esp_key_start");
extern const uint8_t esp_key_end[] asm("_binary_esp_key_end");

int setup_canguard(struct canguard_interface *self, struct program *program,
                   uint32_t base_addr)
{
        memset(self, 0, sizeof(*self));

        /* The private node key comes from the esp.key file by EMBED_FILES. */
        if (esp_key_end - esp_key_start != 32)
                return ESP_ERR_INVALID_SIZE;
        memcpy(self->node.key, esp_key_start, 32);
        c25519_prepare(self->node.key);
        c25519_smult(self->node.pub, c25519_base_x, self->node.key);
        memcpy(self->node.name, "ESP32-C5", 8);
        self->node.addr = base_addr;
        self->program   = program;

        ESP_LOGI(TAG,
                 "Started at base address 0x%x, name '%.16s' with public key:",
                 base_addr, self->node.name);
        ESP_LOG_BUFFER_HEX(TAG, self->node.pub, 32);

        return 0;
}
