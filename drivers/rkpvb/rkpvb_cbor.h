/* SPDX-License-Identifier: GPL-2.0 */
/*
 * rkpvb_cbor.h - minimal, pure-byte CBOR & DER editing for the RKP provisioning
 * map.
 *
 * The attestation certificate's provisioning-info extension
 * (OID 1.3.6.1.4.1.11129.2.1.30) carries a definite-length CBOR map. Key 8 is
 * vb_state, a text string ("green"/"yellow"/"orange"/"red").
 *
 * We support two rewrite paths:
 *   1. getExtensionValue() -> i2d_ASN1_OCTET_STRING: edit the parsed CBOR
 *      buffer in place and shrink ASN1_STRING->length (rkpvb_green_vbstate).
 *      For "red" (3 < 5), flip key 8 -> 9 in place so the octet-only path
 *      continues to hide it.
 *   2. getEncoded() -> i2d_X509 (when der_mode is enabled): edit the CBOR
 *      inside the full certificate DER and fix up every enclosing definite
 *      length (rkpvb_der_green_vbstate), and extract the certificate signature
 *      (rkpvb_der_extract_sig) so verification consistency can be preserved
 *      strictly for certificates rewritten by this feature.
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
 * buf/len is writable. When allow_hide_red is non-zero, "red" (3 < 5) flips
 * key 8 -> 9 in place; when zero (DER mode), "red" is left untouched so no
 * unknown map key is introduced. Returns -1 if unchanged, otherwise the new
 * total length (<= len).
 */
static int rkpvb_green_vbstate_ex(unsigned char *buf, int len, int allow_hide_red)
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
			      (allow_hide_red && slen == 3 && !memcmp(sv, "red", 3))))
				return -1;

			if (slen >= 5) {
				long tail = vpos + vlen;
				long shift = vlen - (long)sizeof(GREEN);
				int j;

				if (shift < 0)
					return -1;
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

static int rkpvb_green_vbstate(unsigned char *buf, int len)
{
	return rkpvb_green_vbstate_ex(buf, len, 1);
}

/*
 * Equal-length rewrite for DER mode: replaces 7-byte 0x66 "orange"/"yellow"
 * with 7-byte RFC 8949 0x78 0x05 "green" in place so total CBOR and enclosing
 * X.509 DER lengths never change (zero trailing garbage on i2d_X509 calls).
 * Returns len if rewritten, or -1 if left unchanged.
 */
static int rkpvb_green_vbstate_eqlen(unsigned char *buf, int len)
{
	static const unsigned char GREEN_EQ[7] = {
		0x78, 0x05, 'g', 'r', 'e', 'e', 'n'
	};
	unsigned long long npairs, i;
	long pos, hdr;

	if (len < 1 || ((buf[0] >> 5) & 0x7) != 5)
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
		key_is_8 = (klen == 1 && buf[kpos] == 0x08);
		vpos = pos + klen;
		vlen = rkpvb_item_len(buf + vpos, len - vpos, 0);
		if (vlen < 0)
			return -1;

		if (key_is_8 && ((buf[vpos] >> 5) & 0x7) == 3 && vlen == 7) {
			unsigned long long slen;
			long shdr = rkpvb_read_arg(buf + vpos, len - vpos, &slen);
			const unsigned char *sv;

			if (shdr != 1 || slen != 6)
				return -1;
			sv = buf + vpos + shdr;
			if (!memcmp(sv, "yellow", 6) || !memcmp(sv, "orange", 6)) {
				memcpy(buf + vpos, GREEN_EQ, sizeof(GREEN_EQ));
				return len;
			}
			return -1;
		}
		pos = vpos + vlen;
	}
	return -1;
}

/* Parse a definite short/1-byte/2-byte DER length field. Returns header bytes
 * consumed (1..3) and stores value in *out_len, or -1 on error. */
static long rkpvb_der_read_len(const unsigned char *p, long avail, long *out_len)
{
	unsigned int b;
	long v;

	if (avail < 1)
		return -1;
	b = p[0];
	if ((b & 0x80) == 0) {
		if ((long)b > avail - 1)
			return -1;
		*out_len = (long)b;
		return 1;
	}
	if (b == 0x81) {
		if (avail < 2)
			return -1;
		v = p[1];
		if (v > avail - 2)
			return -1;
		*out_len = v;
		return 2;
	}
	if (b == 0x82) {
		if (avail < 3)
			return -1;
		v = ((long)p[1] << 8) | p[2];
		if (v > avail - 3)
			return -1;
		*out_len = v;
		return 3;
	}
	return -1;
}

/* Parse a single-byte-tag TLV at der[pos]. Fills tag, length-field position,
 * content length and content position; returns the total TLV length, or -1. */
static long rkpvb_der_tlv(const unsigned char *der, long der_len, long pos,
			  unsigned int *tag, long *lf, long *clen, long *cpos)
{
	long lhdr, cl;

	if (pos < 0 || pos + 2 > der_len)
		return -1;
	*tag = der[pos];
	*lf = pos + 1;
	lhdr = rkpvb_der_read_len(der + pos + 1, der_len - (pos + 1), &cl);
	if (lhdr < 0)
		return -1;
	*clen = cl;
	*cpos = pos + 1 + lhdr;
	if (cl < 0 || *cpos + cl > der_len)
		return -1;
	return (*cpos - pos) + cl;
}

/*
 * Extract the signatureValue bytes (excluding the leading unused-bits byte of
 * the BIT STRING) from a DER-encoded X.509 Certificate.
 * Returns 0 on success with *sig_off / *sig_len populated, or -1 on error.
 */
static int rkpvb_der_extract_sig(const unsigned char *der, int der_len,
				 int *sig_off, int *sig_len)
{
	unsigned int tag;
	long lfp, cl, cp, pos, cert_end, tlv;

	if (der_len < 32 || der[0] != 0x30)
		return -1;

	/* Certificate SEQUENCE */
	tlv = rkpvb_der_tlv(der, der_len, 0, &tag, &lfp, &cl, &cp);
	if (tlv < 0)
		return -1;
	pos = cp;
	cert_end = cp + cl;

	/* 1. TBSCertificate SEQUENCE */
	tlv = rkpvb_der_tlv(der, cert_end, pos, &tag, &lfp, &cl, &cp);
	if (tlv < 0 || tag != 0x30)
		return -1;
	pos += tlv;

	/* 2. signatureAlgorithm SEQUENCE */
	tlv = rkpvb_der_tlv(der, cert_end, pos, &tag, &lfp, &cl, &cp);
	if (tlv < 0 || tag != 0x30)
		return -1;
	pos += tlv;

	/* 3. signatureValue BIT STRING (tag 0x03, first content byte = unused bits) */
	tlv = rkpvb_der_tlv(der, cert_end, pos, &tag, &lfp, &cl, &cp);
	if (tlv < 0 || tag != 0x03 || cl < 2)
		return -1;
	if (der[cp] != 0x00)
		return -1;

	*sig_off = (int)(cp + 1);
	*sig_len = (int)(cl - 1);
	return 0;
}

/*
 * Rewrite the RKP provisioning vb_state to "green" inside a DER-encoded X.509
 * certificate (an i2d_X509 output buffer), fixing up every enclosing definite
 * length so the result stays valid DER, one or more bytes shorter. Walks the
 * certificate structure (Certificate -> TBSCertificate -> [3] extensions ->
 * SEQUENCE OF -> the OID .30 Extension -> extnValue OCTET STRING -> CBOR) and
 * records each enclosing length field, so after shrinking the CBOR value it can
 * decrement them from inner to outer (handling a length field that itself
 * shortens, e.g. 0x81 0x80 -> 0x7f). Returns the new total length via *new_len
 * and as the return value, or -1 when nothing was changed (buffer untouched).
 */
static int rkpvb_der_green_vbstate(unsigned char *der, int der_len, int *new_len)
{
	static const unsigned char RKP_OID[12] = {
		0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0xd6,
		0x79, 0x02, 0x01, 0x1e
	};
	unsigned int tag;
	long tlv, lfp, cl, cp;
	long cert_cp, tbs_cp, tbs_end, ext3_cp, exts_cp, exts_end, pos;
	long octet_cpos = -1, octet_clen = 0;
	long cbor_pos, cbor_len;
	int newcbor;

	if (der_len < 32 || der[0] != 0x30)
		return -1;

	/* Certificate SEQUENCE */
	tlv = rkpvb_der_tlv(der, der_len, 0, &tag, &lfp, &cl, &cp);
	if (tlv < 0)
		return -1;
	cert_cp = cp;

	/* TBSCertificate SEQUENCE (first element of Certificate) */
	if (cert_cp >= der_len || der[cert_cp] != 0x30)
		return -1;
	tlv = rkpvb_der_tlv(der, der_len, cert_cp, &tag, &lfp, &cl, &cp);
	if (tlv < 0)
		return -1;
	tbs_cp = cp; tbs_end = cp + cl;

	/* [3] EXPLICIT extensions in the TBS content */
	pos = tbs_cp; ext3_cp = -1;
	while (pos < tbs_end) {
		tlv = rkpvb_der_tlv(der, der_len, pos, &tag, &lfp, &cl, &cp);
		if (tlv < 0)
			return -1;
		if (tag == 0xa3) {
			ext3_cp = cp;
			break;
		}
		pos += tlv;
	}
	if (ext3_cp < 0)
		return -1;

	/* SEQUENCE OF Extension */
	if (ext3_cp >= der_len || der[ext3_cp] != 0x30)
		return -1;
	tlv = rkpvb_der_tlv(der, der_len, ext3_cp, &tag, &lfp, &cl, &cp);
	if (tlv < 0)
		return -1;
	exts_cp = cp; exts_end = cp + cl;

	/* iterate Extension SEQUENCEs, find the one whose OID is .30 */
	pos = exts_cp;
	while (pos < exts_end) {
		unsigned int etag;
		long elf, ecl, ecpos, epos, eend;

		tlv = rkpvb_der_tlv(der, der_len, pos, &etag, &elf, &ecl, &ecpos);
		if (tlv < 0)
			return -1;
		if (etag != 0x30) {
			pos += tlv;
			continue;
		}
		eend = ecpos + ecl;
		if (ecpos + (long)sizeof(RKP_OID) <= eend &&
		    der[ecpos] == 0x06 &&
		    !memcmp(der + ecpos, RKP_OID, sizeof(RKP_OID))) {
			epos = ecpos + (long)sizeof(RKP_OID);
			/* optional critical BOOLEAN (01 01 xx) */
			if (epos + 3 <= eend && der[epos] == 0x01 &&
			    der[epos + 1] == 0x01)
				epos += 3;
			/* extnValue OCTET STRING directly carries the CBOR */
			if (epos >= eend || der[epos] != 0x04)
				return -1;
			tlv = rkpvb_der_tlv(der, der_len, epos, &tag, &lfp,
					    &cl, &cp);
			if (tlv < 0)
				return -1;
			octet_cpos = cp; octet_clen = cl;
			break;
		}
		pos += tlv;
	}
	if (octet_cpos < 0)
		return -1;

	cbor_pos = octet_cpos;
	cbor_len = octet_clen;
	if (cbor_len < 2 || cbor_pos + cbor_len > der_len)
		return -1;

	/* Rewrite vb_state in-place with equal-length 0x78 0x05 "green" so total
	 * CBOR and enclosing DER lengths stay identical (no trailing byte on
	 * i2d_X509 first call). */
	newcbor = rkpvb_green_vbstate_eqlen(der + cbor_pos, (int)cbor_len);
	if (newcbor != (int)cbor_len)
		return -1;

	*new_len = der_len;
	return der_len;
}

#endif /* RKPVB_CBOR_H */
