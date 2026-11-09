/* Reference implementation for the CANguard protocol.
   Copyright (c) 2026 bellrise */

#ifndef VNODE_H
# define VNODE_H 1

# include <linux/can.h>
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

enum message_source
{
        MSG_A = 'A',
        MSG_B = 'B',
};

struct message
{
        int len;
        int source;
        uint8_t msg[60];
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
        struct message **messages;
        int n_messages;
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
        uint8_t peer_name[16];
        uint8_t peer_pub[32];
        uint8_t peer_sig[64];
        uint8_t send_dkey[32];
        uint8_t recv_dkey[32];
        uint8_t send_mkey[32];
        uint8_t recv_mkey[32];
        size_t send_counter;
        size_t recv_counter;
        struct node *node;
};

struct settings
{
        const char *iface;    /* CAN-compatible interface, like vcan0 */
        const char *name;     /* Node name/serial number */
        const char *testfile; /* File with test conversation */
        uint32_t node_id;     /* Base ID for this node. */
        uint32_t peer_id; /* Base ID for the peer node we want to connect to. */
        int mode;         /* Mode of operation. */
        bool verbose;     /* Verbose mode. */
};

/* setup.c */
int setup_node(struct node *self, struct settings *settings);
int close_node(struct node *self);

/* keyshare.c */
int keyshare_call(struct node *self, struct session *con, uint32_t peer_id);
int keyshare_listen(struct node *self, struct session *con);
int wait_frame(struct node *self, struct canfd_frame *frame, uint32_t addr,
               int timeout_ms);
int wait_frame_err(struct node *self, struct canfd_frame *frame, uint32_t addr,
                   int timeout_ms);

/* hkdf.c */
int hmac_blake2s(uint8_t *out, size_t outlen, uint8_t *key, size_t keylen,
                 uint8_t *text, size_t textlen);
int hkdf_hmac_blake2s(uint8_t *out, size_t outlen, uint8_t *key, size_t keylen,
                      uint8_t *salt, size_t saltlen, uint8_t *info,
                      size_t infolen);

/* session.c */
int frame_encrypt(struct session *con, uint8_t *out, uint8_t *text,
                  int textlen);
int frame_decrypt(struct session *con, uint8_t *out, uint8_t *cipher,
                  int cipherlen);

/* conv.c */
int conv_simulate(struct node *self, struct session *con);

#endif /* VNODE_H */
