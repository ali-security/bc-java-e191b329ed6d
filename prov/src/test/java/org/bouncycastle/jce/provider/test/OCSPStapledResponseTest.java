package org.bouncycastle.jce.provider.test;

import java.math.BigInteger;
import java.security.KeyPair;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.Security;
import java.security.Signature;
import java.security.cert.CertPath;
import java.security.cert.CertPathValidator;
import java.security.cert.CertPathValidatorException;
import java.security.cert.CertificateFactory;
import java.security.cert.PKIXParameters;
import java.security.cert.PKIXRevocationChecker;
import java.security.cert.TrustAnchor;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Date;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import junit.framework.TestCase;
import org.bouncycastle.asn1.ASN1Encoding;
import org.bouncycastle.asn1.ASN1GeneralizedTime;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.DERBitString;
import org.bouncycastle.asn1.DERNull;
import org.bouncycastle.asn1.DEROctetString;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.ocsp.BasicOCSPResponse;
import org.bouncycastle.asn1.ocsp.CertID;
import org.bouncycastle.asn1.ocsp.CertStatus;
import org.bouncycastle.asn1.ocsp.OCSPObjectIdentifiers;
import org.bouncycastle.asn1.ocsp.OCSPResponse;
import org.bouncycastle.asn1.ocsp.OCSPResponseStatus;
import org.bouncycastle.asn1.ocsp.ResponderID;
import org.bouncycastle.asn1.ocsp.ResponseBytes;
import org.bouncycastle.asn1.ocsp.ResponseData;
import org.bouncycastle.asn1.ocsp.SingleResponse;
import org.bouncycastle.asn1.oiw.OIWObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.Certificate;
import org.bouncycastle.asn1.x509.Extensions;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

/**
 * Stapled OCSP responses handed to the provider's PKIXRevocationChecker via setOcspResponses()
 * must be bound to the certificate being checked (CVE-2026-58062): a 'good' response that is
 * not for the certificate's CertID, is not validly signed, or is not a basic OCSP response must
 * not be accepted as proof that the certificate is good.
 */
public class OCSPStapledResponseTest
    extends TestCase
{
    private static final String BC = "BC";

    private KeyPair rootKp;
    private KeyPair caKp;
    private KeyPair eeKp;
    private X509Certificate root;
    private X509Certificate ca;
    private X509Certificate ee;

    public void setUp()
        throws Exception
    {
        Security.addProvider(new BouncyCastleProvider());

        rootKp = TestUtils.generateRSAKeyPair();
        caKp = TestUtils.generateRSAKeyPair();
        eeKp = TestUtils.generateRSAKeyPair();

        root = TestUtils.generateRootCert(rootKp, new X500Name("CN=OCSP Test Root"));
        ca = TestUtils.generateIntermediateCert(caKp.getPublic(), new X500Name("CN=OCSP Test CA"), rootKp.getPrivate(), root);
        // no basic constraints - a true end entity, so ONLY_END_ENTITY checks it.
        ee = TestUtils.createCert(TestUtils.getCertSubject(ca), caKp.getPrivate(), "CN=OCSP Test EE", "SHA256withRSA", null, eeKp.getPublic());
    }

    public void testBoundResponseAccepted()
        throws Exception
    {
        // control: a CA-signed 'good' response for the EE's own CertID validates.
        byte[] stapled = createOcspResponse(createCertID(ca, ee.getSerialNumber()), caKp.getPrivate());

        validate(stapled, false);
        validate(stapled, true);
    }

    public void testResponseForOtherSerialRejected()
        throws Exception
    {
        // a validly signed 'good' response from the same CA, but for a different serial number.
        byte[] stapled = createOcspResponse(createCertID(ca, ee.getSerialNumber().add(BigInteger.ONE)), caKp.getPrivate());

        checkRejected(stapled, "stapled OCSP response for another serial number was accepted");
    }

    public void testResponseForOtherIssuerRejected()
        throws Exception
    {
        // a validly signed 'good' response with the EE's serial number, but for a different issuer.
        byte[] stapled = createOcspResponse(createCertID(root, ee.getSerialNumber()), caKp.getPrivate());

        checkRejected(stapled, "stapled OCSP response for another issuer was accepted");
    }

    public void testBadlySignedResponseRejected()
        throws Exception
    {
        // a 'good' response for the EE's own CertID naming the CA as responder, but signed by another key.
        byte[] stapled = createOcspResponse(createCertID(ca, ee.getSerialNumber()), eeKp.getPrivate());

        checkRejected(stapled, "badly signed stapled OCSP response was accepted");
    }

    public void testNonBasicResponseRejected()
        throws Exception
    {
        // a successful response whose responseType is not id-pkix-ocsp-basic.
        byte[] basic = createOcspResponse(createCertID(ca, ee.getSerialNumber()), caKp.getPrivate());

        ResponseBytes basicBytes = OCSPResponse.getInstance(basic).getResponseBytes();
        ResponseBytes respBytes = new ResponseBytes(new ASN1ObjectIdentifier("1.3.6.1.5.5.7.48.1.99"), basicBytes.getResponse());

        byte[] stapled = new OCSPResponse(new OCSPResponseStatus(OCSPResponseStatus.SUCCESSFUL), respBytes).getEncoded();

        checkRejected(stapled, "stapled non-basic OCSP response was accepted");
    }

    private void checkRejected(byte[] stapled, String failMessage)
        throws Exception
    {
        try
        {
            validate(stapled, false);
            fail(failMessage);
        }
        catch (CertPathValidatorException e)
        {
            // expected - the OCSP check fails over to CRL (absent here), so validation is rejected.
        }

        try
        {
            validate(stapled, true);
            fail(failMessage + " (no fallback)");
        }
        catch (CertPathValidatorException e)
        {
            assertEquals(0, e.getIndex());
            assertEquals("no OCSP response found for certificate", e.getMessage());
        }
    }

    private void validate(byte[] stapled, boolean noFallback)
        throws Exception
    {
        List certs = new ArrayList();
        certs.add(ee);
        certs.add(ca);

        CertPath certPath = CertificateFactory.getInstance("X.509", BC).generateCertPath(certs);

        Set trust = new HashSet();
        trust.add(new TrustAnchor(root, null));

        CertPathValidator cpv = CertPathValidator.getInstance("PKIX", BC);

        PKIXRevocationChecker rv = (PKIXRevocationChecker)cpv.getRevocationChecker();

        Map responses = new HashMap();
        responses.put(ee, stapled);

        rv.setOcspResponses(responses);
        if (noFallback)
        {
            Set options = new HashSet();
            options.add(PKIXRevocationChecker.Option.ONLY_END_ENTITY);
            options.add(PKIXRevocationChecker.Option.NO_FALLBACK);
            rv.setOptions(options);
        }
        else
        {
            rv.setOptions(Collections.singleton(PKIXRevocationChecker.Option.ONLY_END_ENTITY));
        }

        PKIXParameters param = new PKIXParameters(trust);
        param.addCertPathChecker(rv);

        cpv.validate(certPath, param);
    }

    private static CertID createCertID(X509Certificate issuerCert, BigInteger serialNumber)
        throws Exception
    {
        MessageDigest digest = MessageDigest.getInstance("SHA1", BC);
        Certificate issuer = Certificate.getInstance(issuerCert.getEncoded());

        DEROctetString issuerNameHash = new DEROctetString(digest.digest(issuer.getSubject().getEncoded(ASN1Encoding.DER)));
        DEROctetString issuerKeyHash = new DEROctetString(digest.digest(issuer.getSubjectPublicKeyInfo().getPublicKeyData().getBytes()));

        return new CertID(new AlgorithmIdentifier(OIWObjectIdentifiers.idSHA1, DERNull.INSTANCE), issuerNameHash, issuerKeyHash, new ASN1Integer(serialNumber));
    }

    /**
     * Build a 'good' basic OCSP response for certID whose responderID names the CA (by key hash),
     * signed with signingKey.
     */
    private byte[] createOcspResponse(CertID certID, PrivateKey signingKey)
        throws Exception
    {
        MessageDigest digest = MessageDigest.getInstance("SHA1", BC);
        Certificate caCert = Certificate.getInstance(ca.getEncoded());
        ResponderID responderID = new ResponderID(new DEROctetString(digest.digest(caCert.getSubjectPublicKeyInfo().getPublicKeyData().getBytes())));

        Date now = new Date();
        SingleResponse single = new SingleResponse(certID, new CertStatus(), new ASN1GeneralizedTime(new Date(now.getTime() - 60000)), null, (Extensions)null);
        ResponseData tbsResp = new ResponseData(responderID, new ASN1GeneralizedTime(now), new DERSequence(single), (Extensions)null);

        Signature sig = Signature.getInstance("SHA256withRSA", BC);
        sig.initSign(signingKey);
        sig.update(tbsResp.getEncoded(ASN1Encoding.DER));

        BasicOCSPResponse basicResp = new BasicOCSPResponse(tbsResp,
            new AlgorithmIdentifier(PKCSObjectIdentifiers.sha256WithRSAEncryption, DERNull.INSTANCE), new DERBitString(sig.sign()), null);

        ResponseBytes respBytes = new ResponseBytes(OCSPObjectIdentifiers.id_pkix_ocsp_basic, new DEROctetString(basicResp.getEncoded(ASN1Encoding.DER)));

        return new OCSPResponse(new OCSPResponseStatus(OCSPResponseStatus.SUCCESSFUL), respBytes).getEncoded(ASN1Encoding.DER);
    }
}
