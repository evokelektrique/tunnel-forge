#ifndef TUNNEL_FORGE_IKEV1_INTERNAL_H
#define TUNNEL_FORGE_IKEV1_INTERNAL_H

/*
 * ISAKMP payload and exchange-type constants for ikev1.c only (RFC 2408, 2409, NAT-D RFC 3947).
 * Not part of the public JNI/engine API.
 */

#include <stddef.h>
#include <stdint.h>

/* ISAKMP payload types (RFC 2408) */
#define IKE_PT_NONE 0
#define IKE_PT_SA 1
#define IKE_PT_P 2
#define IKE_PT_T 3
#define IKE_PT_KE 4
#define IKE_PT_ID 5
#define IKE_PT_CERT 6
#define IKE_PT_CR 7
#define IKE_PT_HASH 8
#define IKE_PT_SIG 9
#define IKE_PT_NONCE 10
#define IKE_PT_NOTIFY 11
#define IKE_PT_DELETE 12
#define IKE_PT_VID 13
#define IKE_PT_NAT_D 20  /* RFC 3947 */
#define IKE_PT_NAT_OA 21 /* RFC 3947 */
#define IKE_PT_FRAG 132  /* Cisco/Microsoft IKEv1 Fragmentation */

#define IKE_CERT_ENC_X509_SIG 4

/* ISAKMP Identification types (RFC 2407 §4.6.2.1) */
#define IKE_ID_IPV4_ADDR 1
#define IKE_ID_FQDN 2
#define IKE_ID_USER_FQDN 3
#define IKE_ID_IPV6_ADDR 5
#define IKE_ID_DER_ASN1_DN 9

/* Phase 1 Authentication Method & Hash Algorithm (RFC 2409 Appendix A / RFC 4868) */
#define IKE_AUTH_PSK 1
#define IKE_AUTH_RSA_SIG 3
#define IKE_HASH_SHA1 2
#define IKE_HASH_SHA2_256 4

#define IKE_EXCH_MAIN 2
#define IKE_EXCH_AGGRESSIVE 4
#define IKE_EXCH_INFO 5
#define IKE_EXCH_QUICK 32

#define IKE_FLAG_ENC 0x01
#define IKE_FLAG_COMMIT 0x02

/* ISAKMP notify types (RFC 2408/2409) */
#define IKE_N_INVALID_ID_INFORMATION 18
#define IKE_N_INVALID_CERT_AUTHORITY 22
#define IKE_N_INVALID_HASH_INFORMATION 23
#define IKE_N_AUTHENTICATION_FAILED 24
#define IKE_N_CONNECTED 16384

// Vendor ID: MD5 of "RFC 3947"; first 16 bytes used by strongSwan/libreswan.
#define IKE_VID_RFC3947_LEN 16
// Vendor ID: MD5 of "FRAGMENTATION" + 4-byte capability suffix (20 bytes; prefix 16 bytes also accepted).
#define IKE_VID_FRAG_PREFIX_LEN 16
#define IKE_VID_FRAG_LEN 20

#endif
