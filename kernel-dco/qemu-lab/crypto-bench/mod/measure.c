// SPDX-License-Identifier: GPL-2.0-or-later
// 仅用于隔离客户机的同步算法对照。使用公开的合成测试输入。
#include <crypto/aead.h>
#include <crypto/chacha20poly1305.h>
#include <crypto/hash.h>
#include <crypto/sha2.h>
#include <crypto/utils.h>
#include <linux/completion.h>
#include <linux/hex.h>
#include <linux/interrupt.h>
#include <linux/ktime.h>
#include <linux/module.h>
#include <linux/sort.h>
#include <linux/unaligned.h>

#define AAD 127
#define MAXLEN 1428
#define N 8192
#define BATCH 64
static struct tasklet_struct task;
static DECLARE_COMPLETION(done);
static struct crypto_sync_aead *tfm;
static struct aead_request *req;
static struct scatterlist sg;
static u8 key[32], iv[12], *buf;
static u64 samples[N], counter;
static int path, len, offset, error;
static bool serving;

static int vectors(void)
{
	static const char aadhex[] = "6d6573682d646174612d76310011010101010101010101010101010101010101010101010101010101010101010199cc009d1c776e7d6a3bd27e9592cd8bd965d40c75ab9575d6dc76d5fe5e3bbef31e5c830b7b9d03186881febf40acbca2d4b48468046ec937defc4730cea74b008ec7d95479311d37348ce0c9b58ab3e9";
	const u64 n = 0x01020304;
	struct crypto_shash *mac;
	struct hmac_sha256_key hkey;
	u8 expected[40], msg[24], out[40], hop[118], tag[16];
	int i, e;

	if (hex2bin(buf, aadhex, AAD) ||
	    hex2bin(expected, "0b75fa0fde2afe53ffa32b68584678d418f7bbe6a09c5d5da8208a2eaee595427409a38248dc3fff", 40))
		return -EINVAL;
	for (i = 0; i < sizeof(msg); ++i)
		buf[AAD + i] = msg[i] = i;
	put_unaligned_le64(n, iv + 4);
	aead_request_set_crypt(req, &sg, &sg, sizeof(msg), iv);
	e = crypto_aead_encrypt(req);
	if (e || crypto_memneq(expected, buf + AAD, 40))
		return e ?: -EINVAL;
	chacha20poly1305_encrypt(out, msg, sizeof(msg), buf, AAD, n, key);
	if (crypto_memneq(expected, out, 40) ||
	    !chacha20poly1305_decrypt(out, out, 40, buf, AAD, n, key) || memcmp(msg, out, 24))
		return -EINVAL;
	aead_request_set_crypt(req, &sg, &sg, 40, iv);
	e = crypto_aead_decrypt(req);
	if (e || memcmp(buf + AAD, msg, 24))
		return e ?: -EINVAL;
	expected[39] ^= 1;
	memcpy(buf + AAD, expected, 40);
	if (crypto_aead_decrypt(req) != -EBADMSG ||
	    chacha20poly1305_decrypt(out, expected, 40, buf, AAD, n, key))
		return -EINVAL;
	pr_info("BENCH AEAD 127B_AAD vector=ok decrypt=ok bad_tag=rejected\n");
	memcpy(hop, "mesh-hop-frame-v1", 18);
	memset(hop + 18, 0x11, 32);
	memset(hop + 50, 0x33, 16);
	put_unaligned_be32(1, hop + 66);
	memset(hop + 70, 0x44, 16);
	if (hex2bin(hop + 86, "110800640000000000000001abcdef0155555555555555555555555555555555", 32) ||
	    hex2bin(tag, "1b77b332b7aa3cf3cdaf89dea15b75ce", 16))
		return -EINVAL;
	hmac_sha256_preparekey(&hkey, key, sizeof(key));
	hmac_sha256(&hkey, hop, sizeof(hop), out);
	memzero_explicit(&hkey, sizeof(hkey));
	if (crypto_memneq(tag, out, 16))
		return -EINVAL;
	mac = crypto_alloc_shash("hmac(sha256)", 0, 0);
	if (IS_ERR(mac))
		return PTR_ERR(mac);
	e = crypto_shash_setkey(mac, key, sizeof(key));
	if (!e)
		e = crypto_shash_tfm_digest(mac, hop, sizeof(hop), out);
	if (!e && crypto_memneq(tag, out, 16))
		e = -EINVAL;
	if (!e)
		pr_info("BENCH HopAuth driver=%s shash=ok lib=ok\n", crypto_shash_driver_name(mac));
	crypto_free_shash(mac);
	return e;
}

static void measure(struct tasklet_struct *t)
{
	int i;
	serving = in_serving_softirq();
	for (i = 0; i < BATCH; ++i) {
		u64 start, n = ++counter;
		put_unaligned_le64(n, iv + 4);
		start = ktime_get_ns();
		if (path == 1)
			error = crypto_aead_encrypt(req);
		else if (path == 2)
			chacha20poly1305_encrypt(buf + AAD, buf + AAD, len, buf, AAD, n, key);
		samples[offset+i] = ktime_get_ns() - start;
		if (error)
			break;
	}
	complete(&done);
}

static int cmp(const void *a, const void *b)
{
	u64 x = *(const u64 *)a, y = *(const u64 *)b;
	return (x > y) - (x < y);
}

static int run(void)
{
	static const int lengths[] = {64, 512, MAXLEN};
	static const char *const names[] = {"clock", "aead", "lib"};
	int i, j;
	u64 sum;
	for (i = 0; i < ARRAY_SIZE(lengths); ++i) {
		len = lengths[i];
		aead_request_set_crypt(req, &sg, &sg, len, iv);
		for (path = i ? 1 : 0; path <= 2; ++path) {
			for (j = -4; j < N/BATCH; ++j) {
				offset = max(j, 0) * BATCH;
				reinit_completion(&done);
				tasklet_schedule(&task);
				if (!wait_for_completion_timeout(&done, HZ))
					return -ETIMEDOUT;
				if (error || !serving)
					return error ?: -EINVAL;
			}
			sort(samples, N, sizeof(u64), cmp, NULL);
			for (j = 0, sum = 0; j < N; j++)
				sum += samples[j];
			pr_info("BENCH %s len=%d softirq=%d rc=%d n=%d ns mean=%llu p50=%llu p95=%llu p99=%llu max=%llu\n",
				names[path], len, serving, error, N, sum/N, samples[N/2-1],
				samples[N*95/100], samples[N*99/100], samples[N-1]);
		}
	}
	return 0;
}

static int __init bench_init(void)
{
	int i, e;
	for (i = 0; i < sizeof(key); i++)
		key[i] = i;
	tfm = crypto_alloc_sync_aead("rfc7539(chacha20,poly1305)", 0, 0);
	if (IS_ERR(tfm)) {
		pr_err("BENCH alloc=%ld\n", PTR_ERR(tfm));
		return PTR_ERR(tfm);
	}
	pr_info("BENCH driver=%s async=%d iv=%u reqsize=%u\n", crypto_aead_driver_name(&tfm->base),
		!!(crypto_aead_alg(&tfm->base)->base.cra_flags & CRYPTO_ALG_ASYNC),
		crypto_sync_aead_ivsize(tfm), crypto_aead_reqsize(&tfm->base));
	e = crypto_sync_aead_setkey(tfm, key, sizeof(key));
	if (!e)
		e = crypto_sync_aead_setauthsize(tfm, 16);
	if (e || crypto_sync_aead_ivsize(tfm) != sizeof(iv)) {
		e = e ?: -EINVAL;
		goto out;
	}
	buf = kzalloc(AAD + MAXLEN + 16, GFP_KERNEL);
	req = aead_request_alloc(&tfm->base, GFP_KERNEL);
	if (!req || !buf) {
		e = -ENOMEM;
		goto out;
	}
	sg_init_one(&sg, buf, AAD + MAXLEN + 16);
	aead_request_set_callback(req, 0, NULL, NULL);
	aead_request_set_ad(req, AAD);
	e = vectors();
	if (!e) {
		tasklet_setup(&task, measure);
		e = run();
		tasklet_kill(&task);
	}
out:
	pr_info("BENCH result=%d\n", e);
	aead_request_free(req);
	crypto_free_sync_aead(tfm);
	kfree_sensitive(buf);
	memzero_explicit(key, sizeof(key));
	return e;
}
module_init(bench_init);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("隔离客户机同步 AEAD 函数计时");
