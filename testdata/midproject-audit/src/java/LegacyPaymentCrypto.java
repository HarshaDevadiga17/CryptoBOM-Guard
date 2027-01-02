import java.security.KeyPair;
import java.security.KeyPairGenerator;
import javax.crypto.Cipher;

public class LegacyPaymentCrypto {
    private static final String PAYMENT_CIPHER = "DES/ECB/PKCS5Padding";

    public Cipher initLegacyCipher() throws Exception {
        return Cipher.getInstance(PAYMENT_CIPHER);
    }

    public KeyPair generateLegacyKey() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(1024);
        return kpg.generateKeyPair();
    }
}
