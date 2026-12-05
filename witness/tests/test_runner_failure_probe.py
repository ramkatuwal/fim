import os, sys
if os.environ.get("WITNESS_INTENTIONAL_FAILURE") == "1":
    print("FAIL intentional aggregate failure probe")
    sys.exit(1)
print("PASS aggregate failure probe not armed")
