import config
from zapv2 import ZAPv2
from banner import banner
from options import options

#This is for CLI 

banner()
options()
print(f"URL: http://example.com  https://example.com")
config.target_url = input("Target Url: ").strip()



