/* Handshake implementation for CANguard nodes.
   Copyright (c) 2026 bellrise */

#include "vnode.h"
#include <blake2.h>
#include <c25519.h>
#include <canguard.h>
#include <errno.h>
#include <linux/can.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <time.h>
#include <unistd.h>

static int build_keyshare_frame(struct node *self, struct session *con,
                                struct canfd_frame *frame, int flags)
{
        struct canguard_keyshare *ks;
        int namelen;

        ks            = (struct canguard_keyshare *) frame->data;
        frame->can_id = (con->peer_id + con->peer_port) | CAN_EFF_FLAG;
        frame->flags  = 0;
        frame->len    = 64;

        memset(ks, 0, sizeof(*ks));
        ks->ver_port = con->local_port & 0xf;
        ks->flags    = flags;
        ks->addr     = self->node_id;
        memcpy(ks->nonce, con->nonce.local_nonce, 8);

        if (self->name && strlen(self->name)) {
                namelen = strlen(self->name);
                memcpy(ks->name, self->name, (namelen < 16) ? namelen : 16);
                if (namelen < 16)
                        ks->name[namelen] = 0;
        }

        memcpy(ks->pkey, self->pub, 32);

        return 0;
}

int wait_frame(struct node *self, struct canfd_frame *frame, uint32_t addr,
               int timeout_ms)
{
        struct pollfd poll_req;
        struct timespec tstart;
        struct timespec tdiff;
        struct timespec tnow;
        ssize_t process_ms;
        ssize_t nread;

        /* Poll until we get a frame or run out of time. */

        poll_req.fd     = self->can_sock;
        poll_req.events = POLLIN;
        clock_gettime(CLOCK_MONOTONIC, &tstart);

        while (1) {
                clock_gettime(CLOCK_MONOTONIC, &tnow);
                tdiff.tv_sec  = tnow.tv_sec - tstart.tv_sec;
                tdiff.tv_nsec = tnow.tv_nsec - tstart.tv_nsec;
                if (tdiff.tv_nsec < 0) {
                        tdiff.tv_sec  -= 1;
                        tdiff.tv_nsec  = 1000000000 + tdiff.tv_nsec;
                }

                process_ms = tdiff.tv_sec * 1000 + tdiff.tv_nsec / 1000000;
                if (timeout_ms - process_ms < 0)
                        return ETIME;

                nread = poll(&poll_req, 1, timeout_ms - process_ms);
                if (nread != 1)
                        return ETIME;

                nread = read(self->can_sock, frame, CANFD_MTU);
                if (nread == -1)
                        return errno;
                if (nread != CANFD_MTU)
                        continue;
                if ((frame->can_id & CAN_EFF_MASK) == addr)
                        return 0;
        }
}

int wait_frame_err(struct node *self, struct canfd_frame *frame, uint32_t addr,
                   int timeout_ms)
{
        int err;

        err = wait_frame(self, frame, addr, timeout_ms);
        if (err == ETIME) {
                printf("error: time out of %d ms reached when waiting for a "
                       "reply\n",
                       self->response_timeout);
                exit(1);
        }

        if (err != 0) {
                printf("error: while waiting for frame to address %08x\n",
                       addr);
                exit(1);
        }

        return 0;
}

static int generate_session_nonce(struct session *con)
{
        int err;

        /* Collect 8 random bytes for cryptographic purposes. Don't forget about
           the GRND_RANDOM flag! */
        err = getrandom(con->nonce.local_nonce, 8, GRND_RANDOM);
        if (err == -1)
                return 1;

        return 0;
}

static void report_hex_string(const char *name, uint8_t *buf, size_t bufsize)
{
        printf("# %s=", name);
        for (int i = 0; i < bufsize; i++)
                printf("%02hhx", buf[i]);
        printf("\n");
        fflush(stdout);
}

/* Info strings like in CANguard/4: Deriving session keys */
#define TAG_SKEY_TO_INIT   "v=0;d=initiator;p=data"
#define TAG_SKEY_TO_DEVICE "v=0;d=device;p=data"
#define TAG_MKEY_TO_INIT   "v=0;d=initiator;p=mac"
#define TAG_MKEY_TO_DEVICE "v=0;d=device;p=mac"

static int make_session_keys(struct node *self, struct session *con)
{
        const char *send_dkey_info;
        const char *recv_dkey_info;
        const char *send_mkey_info;
        const char *recv_mkey_info;
        uint8_t ecdh_key[32];
        uint8_t nonce[16];
        uint8_t byte;

        /* To follow CANguard/4 for key derivation, we need to construct the
           nonce in such a way that the initiator's nonce is the same. Then
           check for the info input to HKDF to match the direction. */

        memcpy(&nonce[0],
               con->is_initiator ? con->nonce.local_nonce
                                 : con->nonce.peer_nonce,
               8);
        memcpy(&nonce[8],
               con->is_initiator ? con->nonce.peer_nonce
                                 : con->nonce.local_nonce,
               8);

        /* X25519 key exchange. */
        c25519_smult(ecdh_key, con->peer_pub, self->key);

        /* RFC 7748/6.1 specifies that we need to check if the resulting ECDH
           key is all zeroes, after an attack. */

        byte = 0;
        for (int i = 0; i < 32; i++)
                byte |= ecdh_key[i];

        if (byte == 0)
                return EBADE;

        send_dkey_info =
            con->is_initiator ? TAG_SKEY_TO_DEVICE : TAG_SKEY_TO_INIT;
        recv_dkey_info =
            con->is_initiator ? TAG_SKEY_TO_INIT : TAG_SKEY_TO_DEVICE;
        send_mkey_info =
            con->is_initiator ? TAG_MKEY_TO_DEVICE : TAG_MKEY_TO_INIT;
        recv_mkey_info =
            con->is_initiator ? TAG_MKEY_TO_INIT : TAG_MKEY_TO_DEVICE;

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

        if (self->verbose) {
                report_hex_string("ecdh", ecdh_key, 32);
                report_hex_string("send_dkey", con->send_dkey, 32);
                report_hex_string("recv_dkey", con->recv_dkey, 32);
                report_hex_string("send_mkey", con->send_mkey, 32);
                report_hex_string("recv_mkey", con->recv_mkey, 32);
        }

        return 0;
}

int keyshare_call(struct node *self, struct session *con, uint32_t peer_id)
{
        struct canguard_keyshare *ks;
        struct canfd_frame frame;
        uint8_t keyaccept_buffer[8];

        /* Preconfigure session. */
        memset(con, 0, sizeof(*con));
        con->local_port   = 1;
        con->peer_port    = 0;
        con->peer_id      = peer_id;
        con->is_initiator = 1;
        con->node         = self;
        generate_session_nonce(con);

        /* Send initial keyshare frame. */
        build_keyshare_frame(self, con, &frame, 0);
        write(self->can_sock, &frame, CANFD_MTU);

        /* Wait for reply on the selected port. */
        wait_frame_err(self, &frame, self->node_id + con->local_port,
                       self->response_timeout);
        ks             = (struct canguard_keyshare *) frame.data;
        con->peer_port = ks->ver_port & 0xf;
        memcpy(con->nonce.peer_nonce, ks->nonce, 8);
        memcpy(con->peer_pub, ks->pkey, 32);
        memcpy(con->peer_name, ks->name, 16);

        if (make_session_keys(self, con)) {
                printf("error: invalid ECDH key exchange - resulting X25519 "
                       "secret is all zeroes\n");
                exit(1);
        }

        /* Send KEYACCEPT frame as confirmation. If the other side correctly
           decrypts the frame, the session is initialized. */

        getrandom(keyaccept_buffer, 8, GRND_RANDOM);
        frame_encrypt(con, frame.data, keyaccept_buffer, 8);
        frame.can_id = (con->peer_id + con->peer_port) | CAN_EFF_FLAG;
        frame.len    = 8 + 4; /* 8 keyaccept + 4 auth tag */
        frame.flags  = 0;

        write(self->can_sock, &frame, CANFD_MTU);

        return 0;
}

int keyshare_listen(struct node *self, struct session *con)
{
        uint8_t keyaccept_data[60];
        struct canguard_keyshare *ks;
        struct canfd_frame frame;

        /* Preconfigure session. */
        memset(con, 0, sizeof(*con));
        con->local_port   = 1;
        con->peer_port    = 0;
        con->is_initiator = 0;
        con->node         = self;
        generate_session_nonce(con);

        /* Receive a frame on our control port. */
        wait_frame_err(self, &frame, self->node_id, 20000000);
        ks             = (struct canguard_keyshare *) frame.data;
        con->peer_id   = ks->addr;
        con->peer_port = ks->ver_port & 0xf;
        memcpy(con->nonce.peer_nonce, ks->nonce, 8);
        memcpy(con->peer_pub, ks->pkey, 32);
        memcpy(con->peer_name, ks->name, 16);

        if (make_session_keys(self, con)) {
                printf("error: invalid ECDH key exchange - resulting X25519 "
                       "secret is all zeroes\n");
                exit(1);
        }

        /* Key share reply with our public key. */
        build_keyshare_frame(self, con, &frame, 0);
        write(self->can_sock, &frame, CANFD_MTU);

        /* Wait for KEYACCEPT with our data. */
        wait_frame_err(self, &frame, self->node_id + con->local_port, 100);

        if (frame_decrypt(con, keyaccept_data, frame.data, frame.len)) {
                printf("error: tampered KEYACCEPT frame received\n");
                exit(1);
        }

        return 0;
}
