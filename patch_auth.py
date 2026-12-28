import re

with open('brain/api_server.py', 'r') as f:
    content = f.read()

# Replace the pass with raise HTTPException
old_auth = '''if not x_api_key:
        pass 
    try:'''
new_auth = '''if not x_api_key:
        raise HTTPException(status_code=401, detail="X-API-Key header required")
    try:'''

content = content.replace(old_auth, new_auth)

with open('brain/api_server.py', 'w') as f:
    f.write(content)
