import java.security.MessageDigest;
import javax.crypto.Cipher;

public class LegacyService {
    private static final String LEGACY_CIPHER = "DESede/CBC/PKCS5Padding";

    public Cipher legacyTripleDes() throws Exception {
        return Cipher.getInstance(LEGACY_CIPHER);
    }

    public byte[] legacySha1(byte[] payload) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-1");
        return md.digest(payload);
    }
}
