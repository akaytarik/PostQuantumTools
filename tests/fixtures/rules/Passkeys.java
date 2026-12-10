import com.yubico.webauthn.data.COSEAlgorithmIdentifier;
import com.yubico.webauthn.data.PublicKeyCredentialParameters;
import java.util.List;

class Passkeys {
    List<PublicKeyCredentialParameters> params = List.of(
        PublicKeyCredentialParameters.builder().alg(COSEAlgorithmIdentifier.ES256).build(),
        PublicKeyCredentialParameters.builder().alg(COSEAlgorithmIdentifier.RS256).build());
}
