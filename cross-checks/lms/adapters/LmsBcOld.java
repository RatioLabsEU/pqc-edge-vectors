// E9 adapter for Bouncy Castle up to 1.85, where the LMS classes are in org.bouncycastle.pqc.crypto.lms (same code as
// LmsBc.java). The old package is still present, deprecated, in 1.86.
// An exception while decoding the key is reported as "keyreject:<class>"; during verification as "invalid:exc:<class>".
//
// Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
import java.io.BufferedReader;
import java.io.FileReader;
import org.bouncycastle.pqc.crypto.lms.HSSPublicKeyParameters;
import org.bouncycastle.pqc.crypto.lms.HSSSigner;
import org.bouncycastle.util.encoders.Hex;

public class LmsBcOld {
    static byte[] hex(String s) {
        return s.equals("-") ? new byte[0] : Hex.decode(s);
    }

    public static void main(String[] args) throws Exception {
        BufferedReader in = new BufferedReader(new FileReader(args[0]));
        String line;
        while ((line = in.readLine()) != null) {
            String[] t = line.trim().split(" ");
            if (t.length < 5) continue;
            String out;
            HSSPublicKeyParameters pub = null;
            try {
                pub = HSSPublicKeyParameters.getInstance(hex(t[2]));
            } catch (Throwable e) {
                out = "keyreject:" + e.getClass().getSimpleName();
                System.out.println(t[0] + " " + out);
                System.out.flush();
                continue;
            }
            try {
                HSSSigner s = new HSSSigner();
                s.init(false, pub);
                out = s.verifySignature(hex(t[3]), hex(t[4])) ? "valid" : "invalid";
            } catch (Throwable e) {
                out = "invalid:exc:" + e.getClass().getSimpleName();
            }
            System.out.println(t[0] + " " + out);
            System.out.flush();
        }
    }
}
