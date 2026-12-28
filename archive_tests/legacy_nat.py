import logging
from brain.monitoring.logger import structured_logger
from brain.bootstrap.context import BootstrapContext
from brain.bootstrap.infrastructure import InfrastructureManager
logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
ctx = BootstrapContext()
infra = InfrastructureManager(ctx)
infra.ensure_routing_and_nat()
