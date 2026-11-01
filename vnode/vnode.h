/* Reference implementation for the CANguard protocol.
   Copyright (c) 2026 bellrise */

#ifndef VNODE_H
# define VNODE_H 1

# include <stdint.h>

enum mode
{
        VNODE_NONE,
        VNODE_CALL,
        VNODE_LISTEN,
};

struct node
{
        int can_sock;
        int mode;
        int response_timeout;
        const char *name;
        uint32_t node_id;
        uint8_t key[32];
        uint8_t pub[32];
        uint8_t sig[64];
};

struct session
{
        int local_port;
        int peer_port;
        int peer_id;
        uint8_t peer_pub[32];
        uint8_t peer_sig[64];
};

struct settings
{
        const char *iface; /* CAN-compatible interface, like vcan0 */
        const char *name;  /* Node name/serial number */
        uint32_t node_id;  /* Base ID for this node. */
        uint32_t peer_id; /* Base ID for the peer node we want to connect to. */
        int mode;         /* Mode of operation. */
};

/* setup.c */
int setup_node(struct node *self, struct settings *settings);
int close_node(struct node *self);

/* keyshare.c */
int keyshare_call(struct node *self, uint32_t peer_id);
int keyshare_listen(struct node *self);

#endif /* VNODE_H */
