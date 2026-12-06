package io.github.evokelektrique.tunnelforge

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.math.BigInteger
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.Signature
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import java.util.Base64

class IpsecCertificateHelperTest {

    @Test
    fun parsePkcs12ExtractsClientKeyCertAndBundledCa() {
        val caPair = generateRsaKeyPair()
        val clientPair = generateRsaKeyPair()
        val caCert = buildSelfSignedX509(caPair, "Test Root CA", isCa = true)
        val clientCert = buildSignedX509(
            subjectCn = "alice.vpn.example",
            subjectPubEncoded = clientPair.public.encoded,
            issuerCn = "Test Root CA",
            issuerKey = caPair.private,
            sigOid = OID_SHA256_WITH_RSA,
            sigAlg = "SHA256withRSA",
            isCa = false,
        )

        val p12Bytes = buildPkcs12(
            password = "bundle-password",
            key = clientPair.private,
            chain = arrayOf(clientCert, caCert),
            extraCa = caCert,
        )

        val parsed = IpsecCertificateHelper.parsePkcs12(p12Bytes, "bundle-password")
        assertTrue(parsed.clientCertPem.contains("-----BEGIN CERTIFICATE-----"))
        assertTrue(parsed.clientKeyPem.contains("-----BEGIN PRIVATE KEY-----"))
        assertTrue(parsed.caCertPem.contains("-----BEGIN CERTIFICATE-----"))
        assertTrue(parsed.clientSummary.startsWith("alice.vpn.example • 20"))
        assertTrue(parsed.caSummary.startsWith("Test Root CA • 20"))
        assertTrue(IpsecCertificateHelper.rsaKeyMatchesCertificate(parsed.clientKeyPem, parsed.clientCertPem))
    }

    @Test
    fun parsePkcs12RejectsWrongPasswordAndNonRsaKey() {
        val clientPair = generateRsaKeyPair()
        val clientCert = buildSelfSignedX509(clientPair, "rsa-client", isCa = false)
        val p12Bytes = buildPkcs12(
            password = "correct-password",
            key = clientPair.private,
            chain = arrayOf(clientCert),
        )

        assertImportError(IpsecCertificateHelper.ERROR_WRONG_PASSWORD) {
            IpsecCertificateHelper.parsePkcs12(p12Bytes, "wrong-password")
        }

        val ecPair = generateEcKeyPair()
        val ecCert = buildSignedX509(
            subjectCn = "ec-client",
            subjectPubEncoded = ecPair.public.encoded,
            issuerCn = "ec-client",
            issuerKey = ecPair.private,
            sigOid = OID_SHA256_WITH_ECDSA,
            sigAlg = "SHA256withECDSA",
            isCa = false,
        )
        val ecP12Bytes = buildPkcs12(
            password = "ec-password",
            key = ecPair.private,
            chain = arrayOf(ecCert),
        )

        assertImportError(IpsecCertificateHelper.ERROR_NO_RSA_KEY) {
            IpsecCertificateHelper.parsePkcs12(ecP12Bytes, "ec-password")
        }
    }

    @Test
    fun parseX509CertificatesHandlesDerPemAndRejectsGarbage() {
        val pair = generateRsaKeyPair()
        val cert = buildSelfSignedX509(pair, "gateway.example.com", isCa = false)

        val fromDer = IpsecCertificateHelper.parseX509Certificates(cert.encoded)
        assertTrue(fromDer.certPem.contains("-----BEGIN CERTIFICATE-----"))
        assertTrue(fromDer.summary.startsWith("gateway.example.com • 20"))

        val fromPem = IpsecCertificateHelper.parseX509Certificates(fromDer.certPem.toByteArray(Charsets.UTF_8))
        assertEquals(fromDer.certPem, fromPem.certPem)
        assertEquals(fromDer.summary, fromPem.summary)

        assertImportError(IpsecCertificateHelper.ERROR_INVALID_FORMAT) {
            IpsecCertificateHelper.parseX509Certificates("not a certificate".toByteArray())
        }
    }

    @Test
    fun parsePrivateKeyValidatesErrorsAndCertificatePairMatch() {
        val pairA = generateRsaKeyPair()
        val pairB = generateRsaKeyPair()
        val certA = buildSelfSignedX509(pairA, "client-a", isCa = false)
        val certAPem = toPem("CERTIFICATE", certA.encoded)
        val keyAPem = toPem("PRIVATE KEY", pairA.private.encoded)
        val keyBPem = toPem("PRIVATE KEY", pairB.private.encoded)

        val ok = IpsecCertificateHelper.parsePrivateKey(
            bytes = keyAPem.toByteArray(Charsets.UTF_8),
            password = null,
            expectedCertPem = certAPem,
            normalizer = { _, _ -> NormalizedPrivateKeyResult(VpnBridge.CERT_ERR_OK, keyAPem) },
        )
        assertEquals(keyAPem, ok)
        assertTrue(IpsecCertificateHelper.rsaKeyMatchesCertificate(keyAPem, certAPem))
        assertFalse(IpsecCertificateHelper.rsaKeyMatchesCertificate(keyBPem, certAPem))

        assertImportError(IpsecCertificateHelper.ERROR_KEY_MISMATCH) {
            IpsecCertificateHelper.parsePrivateKey(
                bytes = keyBPem.toByteArray(Charsets.UTF_8),
                password = null,
                expectedCertPem = certAPem,
                normalizer = { _, _ -> NormalizedPrivateKeyResult(VpnBridge.CERT_ERR_OK, keyBPem) },
            )
        }

        assertImportError(IpsecCertificateHelper.ERROR_WRONG_PASSWORD) {
            IpsecCertificateHelper.parsePrivateKey(
                bytes = "encrypted-key".toByteArray(),
                password = "bad",
                normalizer = { _, _ -> NormalizedPrivateKeyResult(VpnBridge.CERT_ERR_WRONG_PASSWORD, null) },
            )
        }

        assertImportError(IpsecCertificateHelper.ERROR_NO_RSA_KEY) {
            IpsecCertificateHelper.parsePrivateKey(
                bytes = "ec-key".toByteArray(),
                password = null,
                normalizer = { _, _ -> NormalizedPrivateKeyResult(VpnBridge.CERT_ERR_UNSUPPORTED_KEY, null) },
            )
        }
    }

    private fun assertImportError(expectedCode: String, block: () -> Unit) {
        try {
            block()
            fail("Expected CertificateImportException($expectedCode)")
        } catch (e: CertificateImportException) {
            assertEquals(expectedCode, e.code)
        }
    }

    private fun generateRsaKeyPair(): KeyPair {
        val gen = KeyPairGenerator.getInstance("RSA")
        gen.initialize(2048)
        return gen.generateKeyPair()
    }

    private fun generateEcKeyPair(): KeyPair {
        val gen = KeyPairGenerator.getInstance("EC")
        gen.initialize(ECGenParameterSpec("secp256r1"))
        return gen.generateKeyPair()
    }

    private fun buildPkcs12(
        password: String,
        key: PrivateKey,
        chain: Array<X509Certificate>,
        extraCa: X509Certificate? = null,
    ): ByteArray {
        val ks = KeyStore.getInstance("PKCS12")
        ks.load(null, null)
        val passChars = password.toCharArray()
        ks.setKeyEntry("client", key, passChars, chain)
        if (extraCa != null) {
            ks.setCertificateEntry("ca", extraCa)
        }
        val out = ByteArrayOutputStream()
        ks.store(out, passChars)
        return out.toByteArray()
    }

    private fun buildSelfSignedX509(pair: KeyPair, cn: String, isCa: Boolean): X509Certificate =
        buildSignedX509(
            subjectCn = cn,
            subjectPubEncoded = pair.public.encoded,
            issuerCn = cn,
            issuerKey = pair.private,
            sigOid = OID_SHA256_WITH_RSA,
            sigAlg = "SHA256withRSA",
            isCa = isCa,
        )

    private fun buildSignedX509(
        subjectCn: String,
        subjectPubEncoded: ByteArray,
        issuerCn: String,
        issuerKey: PrivateKey,
        sigOid: ByteArray,
        sigAlg: String,
        isCa: Boolean,
    ): X509Certificate {
        val algId =
            if (sigOid.contentEquals(OID_SHA256_WITH_RSA)) {
                derSequence(sigOid, byteArrayOf(0x05, 0x00))
            } else {
                derSequence(sigOid)
            }
        val version = derExplicit(0, derInteger(BigInteger.valueOf(2)))
        val serial = derInteger(BigInteger.valueOf(System.nanoTime().and(0x7FFFFFFFL) + 1L))
        val issuer = derNameCn(issuerCn)
        val validity = derSequence(derUtcTime("250101000000Z"), derUtcTime("350101000000Z"))
        val subject = derNameCn(subjectCn)
        val extensions =
            if (isCa) {
                val bcValue = derSequence(byteArrayOf(0x01, 0x01, 0xFF.toByte()))
                val bcExt = derSequence(OID_BASIC_CONSTRAINTS, byteArrayOf(0x01, 0x01, 0xFF.toByte()), derOctetString(bcValue))
                derExplicit(3, derSequence(bcExt))
            } else {
                null
            }

        val tbsFields = mutableListOf(version, serial, algId, issuer, validity, subject, subjectPubEncoded)
        if (extensions != null) tbsFields.add(extensions)
        val tbs = derSequence(*tbsFields.toTypedArray())

        val signer = Signature.getInstance(sigAlg)
        signer.initSign(issuerKey)
        signer.update(tbs)
        val sigBytes = signer.sign()

        val certDer = derSequence(tbs, algId, derBitString(sigBytes))
        val cf = CertificateFactory.getInstance("X.509")
        return cf.generateCertificate(ByteArrayInputStream(certDer)) as X509Certificate
    }

    private fun derNameCn(cn: String): ByteArray {
        val atv = derSequence(OID_COMMON_NAME, derUtf8String(cn))
        val rdn = derTag(0x31, atv)
        return derSequence(rdn)
    }

    private fun derSequence(vararg items: ByteArray): ByteArray {
        val body = ByteArrayOutputStream()
        for (item in items) body.write(item)
        return derTag(0x30, body.toByteArray())
    }

    private fun derExplicit(tagNum: Int, content: ByteArray): ByteArray = derTag(0xA0 or tagNum, content)

    private fun derInteger(value: BigInteger): ByteArray = derTag(0x02, value.toByteArray())

    private fun derOctetString(content: ByteArray): ByteArray = derTag(0x04, content)

    private fun derUtf8String(value: String): ByteArray = derTag(0x0C, value.toByteArray(Charsets.UTF_8))

    private fun derUtcTime(value: String): ByteArray = derTag(0x17, value.toByteArray(Charsets.US_ASCII))

    private fun derBitString(content: ByteArray): ByteArray {
        val buf = ByteArray(content.size + 1)
        buf[0] = 0
        System.arraycopy(content, 0, buf, 1, content.size)
        return derTag(0x03, buf)
    }

    private fun derTag(tag: Int, content: ByteArray): ByteArray {
        val out = ByteArrayOutputStream()
        out.write(tag)
        val len = content.size
        when {
            len < 0x80 -> out.write(len)
            len < 0x100 -> {
                out.write(0x81)
                out.write(len)
            }
            else -> {
                out.write(0x82)
                out.write((len ushr 8) and 0xFF)
                out.write(len and 0xFF)
            }
        }
        out.write(content)
        return out.toByteArray()
    }

    private fun toPem(label: String, der: ByteArray): String {
        val b64 = Base64.getEncoder().encodeToString(der)
        val sb = StringBuilder()
        sb.append("-----BEGIN ").append(label).append("-----\n")
        var i = 0
        while (i < b64.length) {
            sb.append(b64, i, (i + 64).coerceAtMost(b64.length)).append('\n')
            i += 64
        }
        sb.append("-----END ").append(label).append("-----")
        return sb.toString()
    }

    companion object {
        // 1.2.840.113549.1.1.11 (sha256WithRSAEncryption)
        private val OID_SHA256_WITH_RSA = byteArrayOf(
            0x06, 0x09, 0x2A, 0x86.toByte(), 0x48, 0x86.toByte(), 0xF7.toByte(), 0x0D, 0x01, 0x01, 0x0B,
        )
        // 1.2.840.10045.4.3.2 (ecdsa-with-SHA256)
        private val OID_SHA256_WITH_ECDSA = byteArrayOf(
            0x06, 0x08, 0x2A, 0x86.toByte(), 0x48, 0xCE.toByte(), 0x3D, 0x04, 0x03, 0x02,
        )
        // 2.5.4.3 (commonName)
        private val OID_COMMON_NAME = byteArrayOf(0x06, 0x03, 0x55, 0x04, 0x03)
        // 2.5.29.19 (basicConstraints)
        private val OID_BASIC_CONSTRAINTS = byteArrayOf(0x06, 0x03, 0x55, 0x1D, 0x13)
    }
}
