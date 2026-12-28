import subprocess
import time
import sys
import os

def main():
    env = dict(os.environ)
    env["API_PORT"] = "5055"
    env["API_HOST"] = "127.0.0.1"
    
    p = subprocess.Popen(
        [sys.executable, "brain/api_server.py"],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True
    )
    time.sleep(4)
    p.poll()
    if p.returncode is not None:
        print(f"Crashed with exit code {p.returncode}")
        print(p.stdout.read())
    else:
        print("Still running. Terminating...")
        p.terminate()
        p.wait()

if __name__ == "__main__":
    main()
