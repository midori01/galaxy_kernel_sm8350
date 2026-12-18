/* SPDX-License-Identifier: GPL-2.0 */
/*
 * rkpvb_cbor.h - minimal, pure-byte CBOR rewrite for the RKP provisioning map.
 *
 * The attestation certificate's provisioning-info extension
 * (OID 1.3.6.1.4.1.11129.2.1.30) carries a definite-length CBOR map. Key 8 is
 * vb_state, a text string ("green"/"yellow"/"orange"/"red"). We rewrite the
 * value an app reads so a non-green state is seen as green, without disturbing
 * the (pair-counted) map header:
 *   - value length >= 5: replace with the 6-byte item 0x65 "green", shift the
 *     trailing bytes left by the size difference, shrink the total length;
 *   - value length  < 5: "green" will not fit, so flip the map key 8 -> 9
 *     (single-byte keys 0x08 -> 0x09); the reader then finds no vb_state.
 *
 * A generic definite-length measurer skips every item (uint/nint/bstr/tstr/
 * array/map/tag/simple/float, 1/2/4/8-byte arguments) so the nested key-5 map
 * before key 8 is stepped over correctly. Anything it cannot measure
 * (indefinite length, nesting deeper than CBOR_MAX_DEPTH) aborts with no change.
 *
 * Pure C, no kernel headers, so the same code unit-tests on the host.
 */
#ifndef RKPVB_CBOR_H
#define RKPVB_CBOR_H

#define CBOR_MAX_DEPTH 16

/* Byte length of the argument that follows the initial byte's low 5 bits. */
static long rkpvb_ai_bytes(unsigned int ai)
{
	switch (ai) {
	case 24: return 1;
	case 25: return 2;
	case 26: return 4;
	case 27: return 8;
	default: return (ai < 24) ? 0 : -1; /* 28..31 reserved/indefinite */
	}
}

/* Read the unsigned argument of an item at p (avail bytes). Returns the value
 * in *val and the count of header bytes (1 + arg bytes) via return; -1 on error. */
static long rkpvb_read_arg(const unsigned char *p, long avail, unsigned long long *val)
{
	unsigned int ai;
	long n, i;

	if (avail < 1)
		return -1;
	ai = p[0] & 0x1f;
	n = rkpvb_ai_bytes(ai);
	if (n < 0)
		return -1;
	if (avail < 1 + n)
		return -1;
	if (n == 0) {
		*val = ai;
	} else {
		unsigned long long v = 0;
		for (i = 0; i < n; i++)
			v = (v << 8) | p[1 + i];
		*val = v;
	}
	return 1 + n;
}

/* Total byte length of one definite-length CBOR item at p. -1 if unmeasurable. */
static long rkpvb_item_len(const unsigned char *p, long avail, int depth)
{
	unsigned int major, ai;
	unsigned long long arg;
	long hdr, used, i;

	if (depth > CBOR_MAX_DEPTH || avail < 1)
		return -1;
	major = (p[0] >> 5) & 0x7;
	ai = p[0] & 0x1f;
	if (ai == 31)			/* indefinite length: give up */
		return -1;
	hdr = rkpvb_read_arg(p, avail, &arg);
	if (hdr < 0)
		return -1;

	switch (major) {
	case 0: case 1:			/* uint, nint */
	case 7:				/* simple/float (no following items) */
		return hdr;
	case 2: case 3:			/* bstr, tstr: arg = byte length */
		if (arg > (unsigned long long)(avail - hdr))
			return -1;
		return hdr + (long)arg;
	case 6:				/* tag: one item follows */
		{
			long inner = rkpvb_item_len(p + hdr, avail - hdr, depth + 1);
			if (inner < 0)
				return -1;
			return hdr + inner;
		}
	case 4:				/* array: arg items */
		if (arg > (unsigned long long)avail)	/* >=1 byte each */
			return -1;
		used = hdr;
		for (i = 0; i < (long)arg; i++) {
			long e = rkpvb_item_len(p + used, avail - used, depth + 1);
			if (e < 0)
				return -1;
			used += e;
		}
		return used;
	case 5:				/* map: arg pairs */
		if (arg > (unsigned long long)avail)	/* >=2 bytes each */
			return -1;
		used = hdr;
		for (i = 0; i < (long)arg; i++) {
			long k = rkpvb_item_len(p + used, avail - used, depth + 1);
			long v;
			if (k < 0)
				return -1;
			used += k;
			v = rkpvb_item_len(p + used, avail - used, depth + 1);
			if (v < 0)
				return -1;
			used += v;
		}
		return used;
	}
	return -1;
}

/*
 * Rewrite vb_state (map key 8) to green in the top-level provisioning map.
 * buf/len is writable. Returns -1 if the buffer was left unchanged, otherwise
 * the new total length (<= len; equal to len for the in-place key-8->9 flip).
 */
static int rkpvb_green_vbstate(unsigned char *buf, int len)
{
	static const unsigned char GREEN[6] = { 0x65, 'g', 'r', 'e', 'e', 'n' };
	unsigned long long npairs, i;
	long pos, hdr;

	if (len < 1 || ((buf[0] >> 5) & 0x7) != 5)	/* must be a map */
		return -1;
	hdr = rkpvb_read_arg(buf, len, &npairs);
	if (hdr < 0)
		return -1;
	pos = hdr;

	for (i = 0; i < npairs; i++) {
		long kpos = pos, klen, vpos, vlen;
		int key_is_8;

		klen = rkpvb_item_len(buf + pos, len - pos, 0);
		if (klen < 0)
			return -1;
		/* key 8 is the single byte 0x08 (major 0, ai 8) */
		key_is_8 = (klen == 1 && buf[kpos] == 0x08);
		vpos = pos + klen;
		vlen = rkpvb_item_len(buf + vpos, len - vpos, 0);
		if (vlen < 0)
			return -1;

		if (key_is_8 && ((buf[vpos] >> 5) & 0x7) == 3) {
			unsigned long long slen;
			long shdr = rkpvb_read_arg(buf + vpos, len - vpos, &slen);
			const unsigned char *sv;

			if (shdr < 0)
				return -1;
			sv = buf + vpos + shdr;		/* the text bytes */

			/* Only touch a recognised verified-boot state, so an
			 * unrelated octet string that merely parses as a map
			 * with an integer key 8 is left alone. "green" is
			 * already correct and needs no change. */
			if (slen == 5 && !memcmp(sv, "green", 5))
				return -1;
			if (!((slen == 6 && (!memcmp(sv, "yellow", 6) ||
					     !memcmp(sv, "orange", 6))) ||
			      (slen == 3 && !memcmp(sv, "red", 3))))
				return -1;

			if (slen >= 5) {
				long tail = vpos + vlen;
				long shift = vlen - (long)sizeof(GREEN);
				int j;

				for (j = 0; j < (int)sizeof(GREEN); j++)
					buf[vpos + j] = GREEN[j];
				if (shift > 0) {
					long k;
					for (k = tail; k < len; k++)
						buf[k - shift] = buf[k];
				}
				return len - (int)shift;
			}
			/* value too short for "green": hide the key (8 -> 9) */
			buf[kpos] = 0x09;
			return len;
		}
		pos = vpos + vlen;
	}
	return -1;
}

#endif /* RKPVB_CBOR_H */
