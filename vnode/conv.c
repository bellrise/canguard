/* Simulate a conversation using a test file.
   Copyright (c) 2026 bellrise */

#include "vnode.h"
#include <errno.h>
#include <linux/can.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

int conv_simulate(struct node *self, struct session *con)
{
        struct canfd_frame frame;
        struct message *msg;
        uint8_t buffer[64];

        for (int i = 0; i < self->n_messages; i++) {
                msg = self->messages[i];

                /* We can either send a frame, or wait for a frame for us. The
                  conversation is synchronous, one frame at a time. */

                if ((msg->source == MSG_A && con->is_initiator)
                    || (msg->source == MSG_B && !con->is_initiator))
                {
                        /* Send it! */
                        frame_encrypt(con, frame.data, msg->msg, msg->len);
                        frame.can_id =
                            (con->peer_id + con->peer_port) | CAN_EFF_FLAG;
                        frame.len   = msg->len + 4; /* 8 data + 4 auth tag */
                        frame.flags = 0;
                        write(self->can_sock, &frame, CANFD_MTU);
                }

                else {
                        /* Receive & validate. */
                        wait_frame_err(self, &frame,
                                       self->node_id + con->local_port, 100);

                        if (msg->len + 4 != frame.len) {
                                printf("error: message %d has invalid length: "
                                       "%d, expected %d\n",
                                       i, msg->len, frame.len - 4);
                                printf("# msg=%d:EMSGSIZE\n", i);
                                continue;
                        }

                        if (frame_decrypt(con, buffer, frame.data, frame.len)) {
                                printf("error: bad decryption, message %d "
                                       "tampered or out-of-order\n",
                                       i);
                                printf("# msg=%d:EBADMSG\n", i);
                                continue;
                        }

                        if (memcmp(buffer, msg->msg, msg->len)) {
                                printf("error: bad decryption, message %d "
                                       "differs from sent\n",
                                       i);
                                printf("# msg=%d:EBADCONTENT\n", i);
                                continue;
                        }

                        printf("# msg=%d:OK\n", i);
                }
        }

        return 0;
}
