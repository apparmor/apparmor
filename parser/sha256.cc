/*
 *   Copyright (c) 2026
 *   Canonical Ltd. (All rights reserved)
 *
 *   This program is free software; you can redistribute it and/or
 *   modify it under the terms of version 2 of the GNU General Public
 *   License published by the Free Software Foundation.
 *
 *   This program is distributed in the hope that it will be useful,
 *   but WITHOUT ANY WARRANTY; without even the implied warranty of
 *   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 *   GNU General Public License for more details.
 *
 *   You should have received a copy of the GNU General Public License
 *   along with this program; if not, contact Canonical Ltd.
 */

/* Minimal self-contained SHA-256 implementation (FIPS 180-4) */

#include <string.h>

#include "sha256.h"

static const uint32_t sha256_k[64] = {
	0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5,
	0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
	0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
	0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
	0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
	0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
	0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
	0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
	0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
	0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
	0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
	0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
	0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5,
	0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
	0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
	0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
};

static inline uint32_t sha256_rotr(uint32_t x, int n) { return (x >> n) | (x << (32 - n)); }

static void sha256_transform(uint32_t state[8], const uint8_t block[64])
{
	uint32_t w[64], a, b, c, d, e, f, g, h, t1, t2;
	int i;

	for (i = 0; i < 16; i++)
		w[i] = ((uint32_t)block[i*4] << 24) | ((uint32_t)block[i*4+1] << 16) |
		       ((uint32_t)block[i*4+2] << 8) | (uint32_t)block[i*4+3];
	for (i = 16; i < 64; i++) {
		uint32_t s0 = sha256_rotr(w[i-15], 7) ^ sha256_rotr(w[i-15], 18) ^ (w[i-15] >> 3);
		uint32_t s1 = sha256_rotr(w[i-2], 17) ^ sha256_rotr(w[i-2], 19) ^ (w[i-2] >> 10);
		w[i] = w[i-16] + s0 + w[i-7] + s1;
	}

	a = state[0]; b = state[1]; c = state[2]; d = state[3];
	e = state[4]; f = state[5]; g = state[6]; h = state[7];

	for (i = 0; i < 64; i++) {
		t1 = h + (sha256_rotr(e, 6) ^ sha256_rotr(e, 11) ^ sha256_rotr(e, 25)) +
		     ((e & f) ^ (~e & g)) + sha256_k[i] + w[i];
		t2 = (sha256_rotr(a, 2) ^ sha256_rotr(a, 13) ^ sha256_rotr(a, 22)) +
		     ((a & b) ^ (a & c) ^ (b & c));
		h = g; g = f; f = e; e = d + t1;
		d = c; c = b; b = a; a = t1 + t2;
	}

	state[0] += a; state[1] += b; state[2] += c; state[3] += d;
	state[4] += e; state[5] += f; state[6] += g; state[7] += h;
}

void sha256_init(struct sha256_ctx *ctx)
{
	ctx->state[0] = 0x6a09e667; ctx->state[1] = 0xbb67ae85;
	ctx->state[2] = 0x3c6ef372; ctx->state[3] = 0xa54ff53a;
	ctx->state[4] = 0x510e527f; ctx->state[5] = 0x9b05688c;
	ctx->state[6] = 0x1f83d9ab; ctx->state[7] = 0x5be0cd19;
	ctx->count = 0;
}

void sha256_update(struct sha256_ctx *ctx, const void *data, size_t len)
{
	const uint8_t *p = (const uint8_t *)data;
	size_t buffered = ctx->count % 64;
	ctx->count += len;

	if (buffered && buffered + len >= 64) {
		size_t fill = 64 - buffered;
		memcpy(ctx->buf + buffered, p, fill);
		sha256_transform(ctx->state, ctx->buf);
		p += fill;
		len -= fill;
		buffered = 0;
	}
	while (len >= 64) {
		sha256_transform(ctx->state, p);
		p += 64;
		len -= 64;
	}
	if (len > 0)
		memcpy(ctx->buf + buffered, p, len);
}

void sha256_final(struct sha256_ctx *ctx, uint8_t digest[32])
{
	uint64_t bits = ctx->count * 8;
	size_t buffered = ctx->count % 64;
	int i;

	ctx->buf[buffered++] = 0x80;
	if (buffered > 56) {
		if (buffered < 64)
			memset(ctx->buf + buffered, 0, 64 - buffered);
		sha256_transform(ctx->state, ctx->buf);
		buffered = 0;
	}
	memset(ctx->buf + buffered, 0, 56 - buffered);
	for (i = 0; i < 8; i++)
		ctx->buf[56 + i] = (uint8_t)(bits >> (56 - i * 8));
	sha256_transform(ctx->state, ctx->buf);

	for (i = 0; i < 8; i++) {
		digest[i*4]   = (uint8_t)(ctx->state[i] >> 24);
		digest[i*4+1] = (uint8_t)(ctx->state[i] >> 16);
		digest[i*4+2] = (uint8_t)(ctx->state[i] >> 8);
		digest[i*4+3] = (uint8_t)(ctx->state[i]);
	}
}

#ifdef UNIT_TEST

#include <stdio.h>

#include "parser.h"
#include "unit_test.h"

static void sha256_hex(const uint8_t digest[SHA256_DIGEST_SIZE],
		       char hex[SHA256_DIGEST_SIZE * 2 + 1])
{
	for (int i = 0; i < SHA256_DIGEST_SIZE; i++)
		sprintf(hex + i * 2, "%02x", digest[i]);
}

/* hash len bytes of data, chunk bytes at a time */
static void sha256_chunked(const uint8_t *data, size_t len, size_t chunk,
			   uint8_t digest[SHA256_DIGEST_SIZE])
{
	struct sha256_ctx ctx;
	size_t n;

	sha256_init(&ctx);
	for (size_t i = 0; i < len; i += n) {
		n = len - i < chunk ? len - i : chunk;
		sha256_update(&ctx, data + i, n);
	}
	sha256_final(&ctx, digest);
}

static int test_known_answers(void)
{
	int rc = 0;
	static const struct {
		const char *msg;
		size_t repeat;
		const char *expected;
	} tests[] = {
		/* FIPS 180-2 appendix B */
		{ "", 1,
		  "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" },
		{ "abc", 1,
		  "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" },
		{ "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", 1,
		  "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1" },
		{ "abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmn"
		  "hijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu", 1,
		  "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1" },
		{ "a", 1000000,
		  "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0" },
		/* the padding fits in, and spills out of, the last block */
		{ "a", 55,
		  "9f4390f8d30c2dd92ec9f095b65e2b9ae9b0a925a5258e241c9f1e910f734318" },
		{ "a", 56,
		  "b35439a4ac6f0948b6d6f9e3c6af0f5f590ce20f1bde7090ef7970686ec6738a" },
		{ "a", 63,
		  "7d3e74a05d7db15bce4ad9ec0658ea98e3f06eeecf16b4c6fff2da457ddc2f34" },
		{ "a", 64,
		  "ffe054fe7ae0cb6dc65c3af9b61d5209f439851db43d0ba5997337df154668eb" },
	};

	for (size_t i = 0; i < sizeof(tests) / sizeof(tests[0]); i++) {
		uint8_t digest[SHA256_DIGEST_SIZE];
		char hex[SHA256_DIGEST_SIZE * 2 + 1];
		struct sha256_ctx ctx;
		size_t len = strlen(tests[i].msg);

		sha256_init(&ctx);
		for (size_t r = 0; r < tests[i].repeat; r++)
			sha256_update(&ctx, tests[i].msg, len);
		sha256_final(&ctx, digest);
		sha256_hex(digest, hex);
		if (strcmp(hex, tests[i].expected) != 0) {
			PERROR("FAIL: sha256 of %zu x \"%s\" is %s, expected %s\n",
			       tests[i].repeat, tests[i].msg, hex,
			       tests[i].expected);
			rc = 1;
		}
	}
	return rc;
}

/* the hash does not depend on how the data is split between updates */
static int test_chunking(void)
{
	int rc = 0;
	uint8_t data[300];

	for (size_t i = 0; i < sizeof(data); i++)
		data[i] = (uint8_t) (i * 7 + 3);

	for (size_t len = 0; len <= sizeof(data); len++) {
		uint8_t whole[SHA256_DIGEST_SIZE];

		sha256_chunked(data, len, sizeof(data), whole);
		for (size_t chunk = 1; chunk <= 130; chunk++) {
			uint8_t digest[SHA256_DIGEST_SIZE];

			sha256_chunked(data, len, chunk, digest);
			if (memcmp(whole, digest, sizeof(digest)) != 0) {
				PERROR("FAIL: sha256 of %zu bytes differs when updated %zu bytes at a time\n",
				       len, chunk);
				rc = 1;
			}
		}
	}
	return rc;
}

int main(void)
{
	int rc = 0;

	if (test_known_answers())
		rc = 1;
	if (test_chunking())
		rc = 1;
	return rc;
}

#endif /* UNIT_TEST */
