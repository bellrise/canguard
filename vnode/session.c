/* Session encryption/decryption for CANguard nodes.
   Copyright (c) 2026 bellrise */

#include "vnode.h"
#include <aes.h>
#include <blake2.h>
#include <canguard.h>
#include <endian.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>

static void report_hex_string(const char *name, uint8_t *buf, size_t bufsize)
{
        printf("# %s=", name);
        for (int i = 0; i < bufsize; i++)
                printf("%02hhx", buf[i]);
        printf("\n");
        fflush(stdout);
}

struct tag_data
{
        uint32_t peer_id;
        uint32_t textlen;
        uint32_t block_id;
        uint8_t cipher[60];
};

int frame_encrypt(struct session *con, uint8_t *out, uint8_t *text, int textlen)
{
        struct aes_ctx aes_context;
        struct tag_data tag_data;
        uint8_t xor_blocks[64];
        uint8_t cipher[64];
        uint8_t auth_tag[4];

        if (textlen < 1 || textlen > 60)
                return EINVAL;

        aes_init(&aes_context, con->send_dkey);
        memset(xor_blocks, 0, sizeof(xor_blocks));

        /* 1. Generate 4 AES blocks from the counter, AES-CTR style. */

        for (size_t i = 0; i < 4; i++) {
                *(uint64_t *) &xor_blocks[i * 16 + 8] =
                    htobe64(con->send_counter + i);
                aes_encrypt(&aes_context, &xor_blocks[i * 16]);
        }

        /* 2. XOR encryption blocks with plain text to get cipher text. */

        for (size_t i = 0; i < textlen; i++)
                cipher[i] = text[i] ^ xor_blocks[i];

        /* 3. Calculate authentication code based on cipher text. */

        memset(&tag_data, 0, sizeof(tag_data));
        tag_data.peer_id  = htobe32(con->peer_id + con->peer_port);
        tag_data.textlen  = htobe32(textlen);
        tag_data.block_id = htobe32(con->send_counter);
        memcpy(tag_data.cipher, cipher, textlen);
        blake2s(auth_tag, 4, &tag_data, 72, con->send_mkey, 32);

        /* Increment frame counter by 4 blocks. */
        con->send_counter += 4;

        /* Construct frame. */
        memcpy(out, cipher, textlen);
        memcpy(&out[textlen], auth_tag, 4);

        if (con->node->verbose) {
                report_hex_string("send_auth_tag", (void *) &auth_tag,
                                  sizeof(auth_tag));
                report_hex_string("send_raw_frame", text, textlen);
                report_hex_string("send_enc_frame", out, textlen + 4);
        }

        return 0;
}

int frame_decrypt(struct session *con, uint8_t *out, uint8_t *cipher,
                  int cipherlen)
{
        struct aes_ctx aes_context;
        struct tag_data tag_data;
        uint8_t xor_blocks[64];
        uint8_t auth_tag[4];
        uint8_t text[64];

        if (cipherlen < 5 || cipherlen > 64)
                return EINVAL;

        aes_init(&aes_context, con->recv_dkey);
        memset(xor_blocks, 0, sizeof(xor_blocks));

        /* 1. Generate 4 AES blocks from the counter, AES-CTR style. */

        for (size_t i = 0; i < 4; i++) {
                *(uint64_t *) &xor_blocks[i * 16 + 8] =
                    htobe64(con->recv_counter + i);
                aes_encrypt(&aes_context, &xor_blocks[i * 16]);
        }

        /* 2. XOR decryption blocks with cipher text to get plain text. */

        for (size_t i = 0; i < cipherlen - 4; i++)
                text[i] = cipher[i] ^ xor_blocks[i];

        /* 3. Calculate authentication code based on cipher text. */

        memset(&tag_data, 0, sizeof(tag_data));
        tag_data.peer_id  = htobe32(con->node->node_id + con->local_port);
        tag_data.textlen  = htobe32(cipherlen - 4);
        tag_data.block_id = htobe32(con->recv_counter);
        memcpy(tag_data.cipher, cipher, cipherlen - 4);
        blake2s(auth_tag, 4, &tag_data, 72, con->recv_mkey, 32);

        /* Increment frame counter by 4 blocks. */
        con->recv_counter += 4;

        if (con->node->verbose) {
                report_hex_string("recv_auth_tag", (void *) &auth_tag,
                                  sizeof(auth_tag));
                report_hex_string("recv_enc_frame", cipher, cipherlen);
                report_hex_string("recv_raw_frame", text, cipherlen - 4);
        }

        if (memcmp(auth_tag, &cipher[cipherlen - 4], 4))
                return EBADMSG;

        /* Construct reply. */

        memcpy(out, text, cipherlen - 4);
        report_hex_string("recv_out_frame", out, cipherlen - 4);

        return 0;
}
