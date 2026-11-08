/* Reference implementation for the CANguard protocol.
   Copyright (c) 2026 bellrise */

#ifndef VNODE_H
# define VNODE_H 1

# include <stdbool.h>
# include <stddef.h>
# include <stdint.h>

# if DEBUG == 1
#  define IF_DEBUG(...) __VA_ARGS__
# else
#  define IF_DEBUG(...)
# endif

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
        bool verbose;
};

struct nonce
{
        uint8_t local_nonce[8];
        uint8_t peer_nonce[8];
};

struct session
{
        int local_port;
        int peer_port;
        int peer_id;
        int is_initiator;
        struct nonce nonce;
        uint8_t peer_pub[32];
        uint8_t peer_sig[64];
        uint8_t send_skey[32];
        uint8_t recv_skey[32];
};

struct settings
{
        const char *iface; /* CAN-compatible interface, like vcan0 */
        const char *name;  /* Node name/serial number */
        uint32_t node_id;  /* Base ID for this node. */
        uint32_t peer_id; /* Base ID for the peer node we want to connect to. */
        int mode;         /* Mode of operation. */
        bool verbose;     /* Verbose mode. */
};

/* setup.c */
int setup_node(struct node *self, struct settings *settings);
int close_node(struct node *self);

/* keyshare.c */
int keyshare_call(struct node *self, uint32_t peer_id);
int keyshare_listen(struct node *self);

/* hkdf.c */
int hmac_blake2s(uint8_t *out, size_t outlen, uint8_t *key, size_t keylen,
                 uint8_t *text, size_t textlen);
int hkdf_hmac_blake2s(uint8_t *out, size_t outlen, uint8_t *key, size_t keylen,
                      uint8_t *salt, size_t saltlen, uint8_t *info,
                      size_t infolen);

#endif /* VNODE_H */
