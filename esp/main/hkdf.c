/* HKDF based on Blake2s function.
   Copyright (c) 2026 bellrise */

#include <blake2.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>

static void xor_buffer(uint8_t *buf, size_t bufsize, uint8_t value)
{
        for (size_t i = 0; i < bufsize; i++)
                buf[i] ^= value;
}

int hmac_blake2s(uint8_t *out, size_t outlen, uint8_t *key, size_t keylen,
                 uint8_t *text, size_t textlen)
{
        blake2s_state hashstate;
        uint8_t ipad[64];
        uint8_t opad[64];

        /* HMAC-Blake2s construction, see RFC 2104 for details. B=64.
           Implementation matches output of hmac.digest(key, text,
           hashlib.blake2s) from Python 3.14.9. */

        if (keylen > 64 || outlen > 32)
                return EINVAL;

        memset(ipad, 0, sizeof(ipad));
        memset(opad, 0, sizeof(opad));

        memcpy(ipad, key, keylen);
        xor_buffer(ipad, 64, 0x36);

        blake2s_init(&hashstate, outlen);
        blake2s_update(&hashstate, ipad, 64);
        blake2s_update(&hashstate, text, textlen);
        blake2s_final(&hashstate, out, outlen);

        memcpy(opad, key, keylen);
        xor_buffer(opad, 64, 0x5c);

        blake2s_init(&hashstate, outlen);
        blake2s_update(&hashstate, opad, 64);
        blake2s_update(&hashstate, out, outlen);
        blake2s_final(&hashstate, out, outlen);

        return 0;
}

int hkdf_hmac_blake2s(uint8_t *out, size_t outlen, uint8_t *key, size_t keylen,
                      uint8_t *salt, size_t saltlen, uint8_t *info,
                      size_t infolen)
{
        uint8_t expandbuf[256];
        uint8_t hmac[32];
        uint8_t prk[32];

        /* HKDF based on RFC 5869, but reduced where L <= HashLen, and info is
           limited to 255 bytes. This reduces the amount of keyed data, but
           allows for easier implementation. */

        if (outlen > 32 || infolen > 255)
                return EINVAL;

        if (hmac_blake2s(prk, 32, salt, saltlen, key, keylen))
                return EINVAL;

        memcpy(expandbuf, info, infolen);
        expandbuf[infolen] = 0x01;

        if (hmac_blake2s(hmac, 32, prk, sizeof(prk), expandbuf, infolen + 1))
                return EINVAL;

        memcpy(out, hmac, outlen);
        return 0;
}
