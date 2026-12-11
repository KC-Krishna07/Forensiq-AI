import sys
sys.path.insert(0, "backend")
import spaces
import uvicorn
from forensiq.main import app

@spaces.GPU
def _gpu_warmup():
    return None

if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=7860)