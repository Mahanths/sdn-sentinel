from brain.bootstrap.orchestrator import BootstrapOrchestrator
from brain.bootstrap.context import BootstrapContext
from brain.bootstrap.infrastructure import InfrastructureManager

ctx = BootstrapContext()
infra = InfrastructureManager(ctx)
infra.ensure_capture_interface()
print(ctx.simulation_mode)
