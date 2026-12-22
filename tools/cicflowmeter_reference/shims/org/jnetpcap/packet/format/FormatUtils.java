package org.jnetpcap.packet.format;
/** Stand-in for jnetpcap's FormatUtils.ip(): dotted IPv4, colon-hex IPv6. */
public class FormatUtils {
    public static String ip(byte[] a) {
        StringBuilder sb = new StringBuilder();
        if (a.length == 4) {
            for (int i = 0; i < 4; i++) { if (i > 0) sb.append('.'); sb.append(a[i] & 0xff); }
        } else {
            for (int i = 0; i < a.length; i += 2) { if (i > 0) sb.append(':'); sb.append(Integer.toHexString(((a[i] & 0xff) << 8) | (a[i + 1] & 0xff))); }
        }
        return sb.toString();
    }
}
