import os
import logging
import time

def setup_logger(phase_name, log_dir):
    os.makedirs(log_dir, exist_ok=True)
    log_file = os.path.join(log_dir, f"{phase_name}.log")
    
    logger = logging.getLogger(phase_name)
    logger.setLevel(logging.INFO)
    
    # Avoid duplicate handlers if setup_logger is called multiple times
    if not logger.handlers:
        fh = logging.FileHandler(log_file)
        fh.setLevel(logging.INFO)
        
        ch = logging.StreamHandler()
        ch.setLevel(logging.INFO)
        
        formatter = logging.Formatter('%(asctime)s - %(levelname)s - %(message)s')
        fh.setFormatter(formatter)
        ch.setFormatter(formatter)
        
        logger.addHandler(fh)
        logger.addHandler(ch)
        
    return logger

class AuditTimer:
    def __init__(self, logger, phase_name):
        self.logger = logger
        self.phase_name = phase_name
        self.start_time = None
        
    def __enter__(self):
        self.start_time = time.time()
        self.logger.info(f"Started {self.phase_name}")
        return self
        
    def __exit__(self, exc_type, exc_val, exc_tb):
        end_time = time.time()
        duration = end_time - self.start_time
        if exc_type is not None:
            self.logger.error(f"{self.phase_name} failed after {duration:.2f} seconds with error: {exc_val}")
        else:
            self.logger.info(f"Completed {self.phase_name} in {duration:.2f} seconds")
