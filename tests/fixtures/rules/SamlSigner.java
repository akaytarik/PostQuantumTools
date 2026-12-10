import javax.xml.crypto.dsig.SignatureMethod;
import org.apache.xml.security.encryption.XMLCipher;
import org.opensaml.xmlsec.signature.support.SignatureConstants;

class SamlSigner {
    String method = SignatureMethod.RSA_SHA1;
    String strong = SignatureConstants.ALGO_ID_SIGNATURE_RSA_SHA256;
    XMLCipher keyCipher = XMLCipher.getInstance(XMLCipher.RSA_v1dot5);
    XMLCipher dataCipher = XMLCipher.getInstance(XMLCipher.AES_128);
    XMLCipher gcm = XMLCipher.getInstance(XMLCipher.AES_256_GCM);
    String uri = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
}
