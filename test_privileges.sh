#!/bin/bash
sudo -n /usr/bin/python3 -c "import os; print('UID:', os.getuid())" 2>&1
