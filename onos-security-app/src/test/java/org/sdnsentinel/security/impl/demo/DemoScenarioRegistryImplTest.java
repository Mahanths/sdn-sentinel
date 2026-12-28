package org.sdnsentinel.security.impl.demo;

import org.junit.Before;
import org.junit.Test;
import org.sdnsentinel.security.model.DemoEvidence;
import org.sdnsentinel.security.model.DemoResult;
import org.sdnsentinel.security.model.EnforcementState;
import org.sdnsentinel.security.service.demo.DemoExecutionContext;
import org.sdnsentinel.security.service.demo.DemoScenario;
import org.sdnsentinel.security.service.demo.ScenarioMetadata;

import java.util.List;
import java.util.Optional;

import static org.junit.Assert.*;

public class DemoScenarioRegistryImplTest {

    private DemoScenarioRegistryImpl registry;
    private MockScenario scenarioA;
    private MockScenario scenarioB;

    @Before
    public void setUp() {
        registry = new DemoScenarioRegistryImpl();
        registry.activate();

        scenarioA = new MockScenario("PORT_SCAN", "Port Scan Simulation");
        scenarioB = new MockScenario("MAC_SPOOF", "MAC Spoofing Simulation");
    }

    @Test
    public void testDynamicBindingAndLookup() {
        assertEquals(0, registry.getAllScenarios().size());

        registry.bindScenario(scenarioA);
        assertEquals(1, registry.getAllScenarios().size());

        Optional<DemoScenario> found = registry.getScenario("PORT_SCAN");
        assertTrue(found.isPresent());
        assertEquals("PORT_SCAN", found.get().getId());

        registry.unbindScenario(scenarioA);
        assertEquals(0, registry.getAllScenarios().size());
        assertFalse(registry.getScenario("PORT_SCAN").isPresent());
    }

    @Test
    public void testProgrammaticRegistrationAndUnregistration() {
        registry.register(scenarioA);
        registry.register(scenarioB);

        assertEquals(2, registry.getAllScenarios().size());
        assertTrue(registry.getScenario("MAC_SPOOF").isPresent());

        registry.unregister("PORT_SCAN");
        assertEquals(1, registry.getAllScenarios().size());
        assertFalse(registry.getScenario("PORT_SCAN").isPresent());
        assertTrue(registry.getScenario("MAC_SPOOF").isPresent());
    }

    @Test
    public void testNullHandlingAndEdgeCases() {
        assertFalse(registry.getScenario(null).isPresent());
        assertFalse(registry.getScenario("NON_EXISTENT").isPresent());

        registry.bindScenario(null);
        registry.register(null);
        registry.unbindScenario(null);
        registry.unregister(null);

        assertEquals(0, registry.getAllScenarios().size());
    }

    @Test
    public void testDeactivateClearsRegistry() {
        registry.bindScenario(scenarioA);
        registry.bindScenario(scenarioB);
        assertEquals(2, registry.getAllScenarios().size());

        registry.deactivate();
        assertEquals(0, registry.getAllScenarios().size());
    }

    private static class MockScenario implements DemoScenario {
        private final String id;
        private final String name;

        MockScenario(String id, String name) {
            this.id = id;
            this.name = name;
        }

        @Override
        public String getId() {
            return id;
        }

        @Override
        public ScenarioMetadata getMetadata() {
            return ScenarioMetadata.builder().id(id).name(name).build();
        }

        @Override
        public DemoEvidence getExpectedEvidence() {
            return DemoEvidence.builder().expectedState(EnforcementState.VERIFIED).build();
        }

        @Override
        public DemoResult execute(DemoExecutionContext context) {
            return DemoResult.builder().scenarioId(id).success(true).message("Mock Success").build();
        }
    }
}
