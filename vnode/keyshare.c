/* Handshake implementation for CANguard nodes.
   Copyright (c) 2026 bellrise */

#include "vnode.h"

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
        int err;

        ks = (struct canguard_keyshare *) frame->data;
        frame->can_id = (con->peer_id + con->peer_port) | CAN_EFF_FLAG;
        frame->flags = 0;
        frame->len = 64;

        memset(ks, 0, sizeof(*ks));
        ks->ver_port = con->local_port & 0xF;
        ks->flags = flags;
        ks->addr = self->node_id;

        /* Collect 8 random bytes for cryptographic purposes. Don't forget about
           the GRND_RANDOM flag! */
        err = getrandom(ks->nonce, 8, GRND_RANDOM);
        if (err == -1)
                return 1;

        if (self->name && strlen(self->name)) {
                namelen = strlen(self->name);
                memcpy(ks->name, self->name, (namelen < 16) ? namelen : 16);
                if (namelen < 16)
                        ks->name[namelen] = 0;
        }

        memcpy(ks->pkey, self->pub, 32);

        return 0;
}

static void __attribute__((unused))
dump_keyshare_frame(struct canguard_keyshare *ks)
{
        printf("| ver=%x port=%x flags=%x addr=%08x\n",
               (ks->ver_port & 0xF0) >> 4, ks->ver_port & 0xF, ks->flags,
               ks->addr);
        printf("| nonce=");
        for (int i = 0; i < 8; i++)
                printf("%02hhx", ks->nonce[i]);
        printf("\n| name=%.16s\n", ks->name);
        printf("| pub=");
        for (int i = 0; i < 32; i++)
                printf("%02hhx", ks->pkey[i]);
        printf("\n");
}

static int wait_frame(struct node *self, struct canfd_frame *frame,
                      uint32_t addr, int timeout_ms)
{
        struct pollfd poll_req;
        struct timespec tstart;
        struct timespec tdiff;
        struct timespec tnow;
        ssize_t process_ms;
        ssize_t nread;

        /* Poll until we get a frame or run out of time. */

        poll_req.fd = self->can_sock;
        poll_req.events = POLLIN;
        clock_gettime(CLOCK_MONOTONIC, &tstart);

        while (1) {
                clock_gettime(CLOCK_MONOTONIC, &tnow);
                tdiff.tv_sec = tnow.tv_sec - tstart.tv_sec;
                tdiff.tv_nsec = tnow.tv_nsec - tstart.tv_nsec;
                if (tdiff.tv_nsec < 0) {
                        tdiff.tv_sec -= 1;
                        tdiff.tv_nsec = 1000000000 + tdiff.tv_nsec;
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

static int wait_frame_err(struct node *self, struct canfd_frame *frame,
                          uint32_t addr, int timeout_ms)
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

int keyshare_call(struct node *self, uint32_t peer_id)
{
        struct canguard_keyshare *ks;
        struct canfd_frame frame;
        struct session con;
        uint8_t shared_secret[32];

        /* Preconfigure session. */
        con.local_port = 1;
        con.peer_port = 0;
        con.peer_id = peer_id;

        /* Send initial keyshare frame. */
        build_keyshare_frame(self, &con, &frame, CANGUARD_FWANTSIGN);
        write(self->can_sock, &frame, CANFD_MTU);

        /* Wait for reply on the selected port. */
        wait_frame_err(self, &frame, self->node_id + con.local_port,
                       self->response_timeout);
        ks = (struct canguard_keyshare *) frame.data;
        con.peer_port = ks->ver_port & 0xF;
        memcpy(con.peer_pub, ks->pkey, 32);

        /* ECDH key exchange */
        c25519_smult(shared_secret, con.peer_pub, self->key);
        printf("ecdh        ");
        for (int i = 0; i < 32; i++)
                printf("%02hhx", shared_secret[i]);
        printf("\n");

        if (ks->flags & CANGUARD_FWITHSIGN) {
                wait_frame_err(self, &frame, self->node_id + con.local_port,
                               self->response_timeout);
                if (frame.len != 64) {
                        printf("error: expected key signature to have 64 B "
                               "payload, got %d\n",
                               frame.len);
                        exit(1);
                }

                memcpy(con.peer_sig, frame.data, 64);
        }

        return 0;
}

int keyshare_listen(struct node *self)
{
        struct canguard_keyshare *ks;
        struct canfd_frame frame;
        struct session con;
        uint8_t shared_secret[32];

        con.local_port = 1;
        con.peer_port = 0;

        /* Receive a frame on our control port. */
        wait_frame_err(self, &frame, self->node_id, 20000000);
        ks = (struct canguard_keyshare *) frame.data;
        con.peer_id = ks->addr;
        con.peer_port = ks->ver_port & 0xF;
        memcpy(con.peer_pub, ks->pkey, 32);

        /* ECDH key exchange */
        c25519_smult(shared_secret, con.peer_pub, self->key);
        printf("ecdh        ");
        for (int i = 0; i < 32; i++)
                printf("%02hhx", shared_secret[i]);
        printf("\n");

        /* Build reply of our public key, along with the signature. */
        build_keyshare_frame(self, &con, &frame, CANGUARD_FWITHSIGN);
        write(self->can_sock, &frame, CANFD_MTU);

        frame.len = 64;
        memcpy(frame.data, self->sig, 64);
        write(self->can_sock, &frame, CANFD_MTU);

        return 0;
}
