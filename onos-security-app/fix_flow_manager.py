import re

with open("src/main/java/org/sdnsentinel/security/impl/FlowManagerImpl.java", "r") as f:
    content = f.read()

exception_rules = """
            if ("DROP_LAN_PERMIT_DHCP_DNS_CTRL".equals(treatmentType)) {
                TrafficTreatment allowTreatment = DefaultTrafficTreatment.builder().setOutput(PortNumber.NORMAL).build();
                
                // DNS UDP 53
                TrafficSelector dnsSelector = DefaultTrafficSelector.builder()
                    .matchEthSrc(MacAddress.valueOf(mac))
                    .matchEthType(org.onlab.packet.Ethernet.TYPE_IPV4)
                    .matchIPProtocol(org.onlab.packet.IPv4.PROTOCOL_UDP)
                    .matchUdpDst(org.onlab.packet.TpPort.tpPort(53))
                    .build();
                rulesToInstall.add(DefaultFlowRule.builder()
                    .forDevice(deviceId).withSelector(dnsSelector).withTreatment(allowTreatment)
                    .withPriority(priority + 5).forTable(0).fromApp(appId).makePermanent().build());

                // DHCP UDP 68 -> 67
                TrafficSelector dhcpSelector = DefaultTrafficSelector.builder()
                    .matchEthSrc(MacAddress.valueOf(mac))
                    .matchEthType(org.onlab.packet.Ethernet.TYPE_IPV4)
                    .matchIPProtocol(org.onlab.packet.IPv4.PROTOCOL_UDP)
                    .matchUdpSrc(org.onlab.packet.TpPort.tpPort(68))
                    .matchUdpDst(org.onlab.packet.TpPort.tpPort(67))
                    .build();
                rulesToInstall.add(DefaultFlowRule.builder()
                    .forDevice(deviceId).withSelector(dhcpSelector).withTreatment(allowTreatment)
                    .withPriority(priority + 5).forTable(0).fromApp(appId).makePermanent().build());
            }
"""

content = content.replace(".withPriority(priority + 5).forTable(0).fromApp(appId).makePermanent().build());\n\n        } else if (\"METER_BIDIRECTIONAL\".equals(treatmentType)) {", 
                          ".withPriority(priority + 5).forTable(0).fromApp(appId).makePermanent().build());\n" + exception_rules + "\n        } else if (\"METER_BIDIRECTIONAL\".equals(treatmentType)) {")

with open("src/main/java/org/sdnsentinel/security/impl/FlowManagerImpl.java", "w") as f:
    f.write(content)
