import cic.cs.unb.ca.jnetpcap.BasicFlow;
import cic.cs.unb.ca.jnetpcap.BasicPacketInfo;
import cic.cs.unb.ca.jnetpcap.FlowGenerator;
import cic.cs.unb.ca.jnetpcap.IdGenerator;
import java.io.BufferedReader;
import java.io.FileReader;
import java.io.FileWriter;
import java.io.PrintWriter;
import java.lang.reflect.Field;
import java.util.HashMap;

/**
 * Feeds decoded packets (CSV: ts_us,src_hex,dst_hex,sport,dport,proto,payload,header,flags,window) through
 * CICFlowMeter's own FlowGenerator/BasicFlow and writes each finished flow with BasicFlow.dumpFlowBasedFeatures().
 * Usage: java Harness packets.csv flows.csv flowTimeoutUs activityTimeoutUs
 */
public class Harness {
    static byte[] hex(String s) {
        byte[] b = new byte[s.length() / 2];
        for (int i = 0; i < b.length; i++) b[i] = (byte) Integer.parseInt(s.substring(2 * i, 2 * i + 2), 16);
        return b;
    }

    public static void main(String[] args) throws Exception {
        FlowGenerator gen = new FlowGenerator(true, Long.parseLong(args[2]), Long.parseLong(args[3]));
        PrintWriter out = new PrintWriter(new FileWriter(args[1]));
        gen.addFlowListener(flow -> out.println(flow.dumpFlowBasedFeatures()));
        IdGenerator ids = new IdGenerator();
        try (BufferedReader r = new BufferedReader(new FileReader(args[0]))) {
            String line = r.readLine();
            while ((line = r.readLine()) != null) {
                String[] f = line.split(",");
                BasicPacketInfo p = new BasicPacketInfo(ids);
                p.setTimeStamp(Long.parseLong(f[0]));
                p.setSrc(hex(f[1]));
                p.setDst(hex(f[2]));
                p.setSrcPort(Integer.parseInt(f[3]));
                p.setDstPort(Integer.parseInt(f[4]));
                int proto = Integer.parseInt(f[5]);
                p.setProtocol(proto);
                p.setPayloadBytes(Long.parseLong(f[6]));
                p.setHeaderBytes(Long.parseLong(f[7]));
                if (proto == 6) {
                    int fl = Integer.parseInt(f[8]);
                    p.setTCPWindow(Integer.parseInt(f[9]));
                    p.setFlagFIN((fl & 0x01) != 0); p.setFlagSYN((fl & 0x02) != 0); p.setFlagRST((fl & 0x04) != 0);
                    p.setFlagPSH((fl & 0x08) != 0); p.setFlagACK((fl & 0x10) != 0); p.setFlagURG((fl & 0x20) != 0);
                    p.setFlagECE((fl & 0x40) != 0); p.setFlagCWR((fl & 0x80) != 0);
                }
                gen.addPacket(p);
            }
        }
        Field cur = FlowGenerator.class.getDeclaredField("currentFlows");   // end of capture: flows with 2+ packets
        cur.setAccessible(true);
        @SuppressWarnings("unchecked")
        HashMap<String, BasicFlow> flows = (HashMap<String, BasicFlow>) cur.get(gen);
        for (BasicFlow fl : flows.values()) if (fl.packetCount() > 1) out.println(fl.dumpFlowBasedFeatures());
        out.close();
    }
}
