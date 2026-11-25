/* Protocol definitions & framing for CANguard
   Copyright (c) 2026 bellrise */

#ifndef CANGUARD_H
# define CANGUARD_H 1

# include <stddef.h>
# include <stdint.h>

/* This header contains C definitions for the CANguard protocol. When talking
   about the handshake, side A is the initiator with the first packet and side B
   is the receiver. */

# define CANGUARD_VER 0

/* Allowed amount of skipped counters during packet drop. */
# define CANGUARD_SKIP_COUNTERS 8

/* Frame types. */
# define CANGUARD_KEYSHARE 0x00 /* Initial key sharing frame */
# define CANGUARD_LINKSTOP 0x01 /* Link stop frame */

/* Error reasons. */
# define CANGUARD_END        0x00 /* End connection. */
# define CANGUARD_BADDECRYPT 0x01 /* Could not decrypt within N counters. */

/* Node address block starts from the BASEID, incrementing by 16 per node. This
   means that every node gets a control port at offset 0, and 15 additional
   communication ports ending at 0xF. */
# define CANGUARD_CTRLPORT 0x0
# define CANGUARD_LASTPORT 0xf

/* Flags for the keyshare frames. */
# define CANGUARD_FWANTSIGN 0x01 /* Request a signature from the peer. */
# define CANGUARD_FWITHSIGN 0x10 /* Next frame contains the key signature. */

/* Sent as the first two frames in the handshake. Unfortunately we cannot use
   bitfields for ver and port, as they are non-portable. */
struct canguard_keyshare
{
        uint8_t ver_port;   /* Protocol framing format and local port number. */
        uint8_t flags;      /* One of CANGUARD_F* */
        uint8_t user_flags; /* Custom flags for users. */
        uint8_t frame_type; /* Type of frame, this must be CANGUARD_KEYSHARE. */
        uint32_t addr;      /* Calling address. */
        uint8_t nonce[8];   /* Random value for handshake. */
        uint8_t name[16];   /* Node name. */
        uint8_t pkey[32];   /* Public key component of Curve25519. */
};

struct canguard_keysign
{
        uint8_t sign[64]; /* Public key ed25519 signature. */
};

struct canguard_linkstop
{
        uint8_t ver_port;   /* Protocol framing format and local port number. */
        uint8_t flags;      /* One of CANGUARD_F* */
        uint8_t user_flags; /* Custom flags for users. */
        uint8_t frame_type; /* Type of frame, this must be CANGUARD_LINKSTOP. */
        uint32_t addr;      /* Calling address. */
        uint8_t reason;     /* Error reason. */
        uint8_t resv[7];    /* Zeroed data. */
        uint8_t mac[4];     /* Authentication tag. */
};

struct canguard_node
{
        uint8_t name[16]; /* Name of node. */
        uint8_t key[32];  /* Private key. */
        uint8_t pub[32];  /* Public key. */
        uint8_t sig[64];  /* Public key signature. */
        uint32_t addr;    /* Base node address. */
};

struct canguard_session
{
        uint8_t send_dkey[32]; /* Data send. */
        uint8_t recv_dkey[32]; /* Data recv. */
        uint8_t send_mkey[32]; /* Auth send. */
        uint8_t recv_mkey[32]; /* Auth recv. */
        uint32_t send_counter;
        uint32_t recv_counter;
        uint32_t peer_addr; /* Peer node address. */
};

#endif /* CANGUARD_H */
