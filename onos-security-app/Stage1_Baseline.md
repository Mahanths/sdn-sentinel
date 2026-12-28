# Stage 1 Baseline — ONOS Security Platform (`onos-security-app`)

**Status**: ✅ ACCEPTED & FROZEN  
**Timestamp**: 2026-07-12  
**Tag / Snapshot**: `Stage1_Baseline_v1.0.0-SNAPSHOT`

---

## 1. Environment & Version Specification
- **Controller Platform**: Apache ONOS `2.7.0` (REST API `/onos/v1`)
- **OSGi Container**: Apache Karaf `4.2.14` (OSGi R6 / Felix Resolver)
- **Java Runtime**: JDK `11` (`maven.compiler.release` = 11)
- **Build Tool**: Apache Maven `3.8+` (`maven-bundle-plugin` `5.1.8`, `onos-maven-plugin` `2.4.0`)

---

## 2. Artifact & Bundle Identifiers
- **Application ID (ONOS)**: `178` (`org.sdnsentinel.security`)
- **Application Title**: `SDN Sentinel Security Platform`
- **Application Category**: `Security`
- **Bundle ID (Karaf Runtime)**: `221` (Numerical ID dynamically assigned on deployment)
- **Bundle Symbolic Name (`Bundle-SymbolicName`)**: `org.sdnsentinel.security`
- **Bundle Version**: `1.0.0.SNAPSHOT`
- **Feature Repository**: `mvn:org.sdnsentinel.security/onos-security-app/1.0.0-SNAPSHOT/xml/features`
- **Feature Name**: `onos-security-app`

---

## 3. Golden Build & Deployment Commands

### A. Clean Rebuild (Host Terminal inside `onos-security-app`)
```bash
cd /home/mahanth-s/sdnproject/onos-security-app
mvn clean install
```

### B. REST API Reinstallation (Host Terminal)
```bash
curl -sSl --user karaf:karaf -X DELETE http://localhost:8181/onos/v1/applications/org.sdnsentinel.security || true
curl -sSl --user karaf:karaf -X POST -H "Content-Type: application/octet-stream" --data-binary @target/onos-security-app-1.0.0-SNAPSHOT.oar http://localhost:8181/onos/v1/applications?activate=true | tee /home/mahanth-s/sdnproject/scratch/install-output.txt
```

### C. OSGi Feature & Bundle Verification (Direct SSH to Karaf Port `8101`)
```bash
sshpass -p karaf ssh -p 8101 -o StrictHostKeyChecking=no karaf@localhost "feature:install -v onos-security-app"
sshpass -p karaf ssh -p 8101 -o StrictHostKeyChecking=no karaf@localhost "bundle:list | grep -i sentinel"
```

### D. Declarative Services (`AppComponent`) Verification
```bash
sshpass -p karaf ssh -p 8101 -o StrictHostKeyChecking=no karaf@localhost "scr:info org.sdnsentinel.security.AppComponent"
sshpass -p karaf ssh -p 8101 -o StrictHostKeyChecking=no karaf@localhost "diag 221"
```

---

## 4. Final Accepted Configuration (`pom.xml`)

### A. Maven Bundle Plugin (`5.1.8`) Configuration
```xml
<plugin>
    <groupId>org.apache.felix</groupId>
    <artifactId>maven-bundle-plugin</artifactId>
    <version>5.1.8</version>
    <extensions>true</extensions>
    <configuration>
        <instructions>
            <Bundle-SymbolicName>${onos.app.name}</Bundle-SymbolicName>
            <Import-Package>!java.*,*</Import-Package>
            <Export-Package>
                org.sdnsentinel.security,
                org.sdnsentinel.security.service,
                org.sdnsentinel.security.model,
                org.sdnsentinel.security.command,
                org.sdnsentinel.security.event,
                org.sdnsentinel.security.plugin,
                org.sdnsentinel.security.config,
                org.sdnsentinel.security.exception,
                org.sdnsentinel.security.util
            </Export-Package>
        </instructions>
    </configuration>
</plugin>
```

---

## 5. Final Accepted OSGi Manifest (`META-INF/MANIFEST.MF`)

```manifest
Manifest-Version: 1.0
Bnd-LastModified: 1783839470000
Build-Jdk-Spec: 11
Bundle-Description: ONOS Security Platform — Zero-Trust SDN Enforcement Engine
Bundle-ManifestVersion: 2
Bundle-Name: onos-security-app
Bundle-SymbolicName: org.sdnsentinel.security
Bundle-Version: 1.0.0.SNAPSHOT
Created-By: Apache Maven Bundle Plugin 5.1.8
Export-Package: org.sdnsentinel.security;version="1.0.0",
 org.sdnsentinel.security.service;version="1.0.0",
 org.sdnsentinel.security.model;version="1.0.0",
 org.sdnsentinel.security.command;version="1.0.0",
 org.sdnsentinel.security.event;version="1.0.0",
 org.sdnsentinel.security.plugin;version="1.0.0",
 org.sdnsentinel.security.config;version="1.0.0",
 org.sdnsentinel.security.exception;version="1.0.0",
 org.sdnsentinel.security.util;version="1.0.0"
Import-Package: com.fasterxml.jackson.core;version="[2.11,3)",
 com.fasterxml.jackson.databind;version="[2.11,3)",
 org.onlab.packet;version="[2.7,3)",
 org.onlab.util;version="[2.7,3)",
 org.onosproject.core;version="[2.7,3)",
 org.onosproject.event;version="[2.7,3)",
 org.osgi.service.cm;version="[1.6,2)",
 org.osgi.service.component;version="[1.3,2)",
 org.slf4j;version="[1.7,2)"
Provide-Capability: osgi.service;objectClass:List<String>="org.sdnsentinel.security.config.SecurityConfig",
 osgi.service;objectClass:List<String>="org.sdnsentinel.security.service.SecurityService"
Require-Capability: osgi.service;filter:="(objectClass=org.onosproject.core.CoreService)";effective:=active,
 osgi.service;filter:="(objectClass=org.onosproject.event.EventDeliveryService)";effective:=active,
 osgi.service;filter:="(objectClass=org.osgi.service.cm.ConfigurationAdmin)";effective:=active,
 osgi.extender;filter:="(&(osgi.extender=osgi.component)(version>=1.4.0)(!(version>=2.0.0)))",
 osgi.ee;filter:="(&(osgi.ee=JavaSE)(version=11))"
Service-Component: OSGI-INF/org.sdnsentinel.security.AppComponent.xml,
 OSGI-INF/org.sdnsentinel.security.config.SecurityConfig.xml
Tool: Bnd-6.3.1.202206071316
```

---

## 6. Root Cause Resolution Record (`osgi.wiring.package=java.io` & `org.slf4j`)
- **Resolved Issue**: `BundleException: Duplicate import: org.slf4j` & `missing requirement [org.sdnsentinel.security/1.0.0.SNAPSHOT] osgi.wiring.package; filter:="(osgi.wiring.package=java.io)"`
- **Root Cause**: Bnd (`<Import-Package>*</Import-Package>`) previously scanned Java bytecode and explicitly added system `java.*` packages (`java.io`, `java.lang`, `java.util`) to `Import-Package`. Because Karaf delegates `java.*` via bootdelegation (`system.bundle`), no bundle explicitly exports `osgi.wiring.package=java.io`, causing feature resolution to fail inside `felix.utils.resource.ResourceBuilder.normalizeImportClauses`.
- **Applied Fix**: Excluded JDK system packages using `!java.*,*` in `pom.xml`.

---

## 7. Known Deferred Work (Subsequent Stages)
- **Stage 2**: Core Zero-Trust Persistence (`SecurityStore`, `HostContextManager`, `ProtectedAssetsRegistry`).
- **Stage 3**: REST API layer (`/onos/v1/security/*`) & Swagger documentation (deferred from Stage 1 to maintain isolation between core runtime and HTTP endpoints).
- **Stages 4–12**: Policy state machines, ML feature extraction, multi-stage atomic enforcement, verification, and automated rollback pipelines.
