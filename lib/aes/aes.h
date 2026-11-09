#ifndef _AES_H_
#define _AES_H_

#include <stddef.h>
#include <stdint.h>

#define AES256         1
#define AES_BLOCKLEN   16 // Block length in bytes - AES is 128b block only
#define AES_KEYLEN     32
#define AES_keyExpSize 240

struct aes_ctx
{
        uint8_t RoundKey[AES_keyExpSize];
};

void aes_init(struct aes_ctx *ctx, const uint8_t *key);
void aes_encrypt(const struct aes_ctx *ctx, uint8_t *buf);
void aes_decrypt(const struct aes_ctx *ctx, uint8_t *buf);

#endif // _AES_H_
