import sys
sys.path.insert(0, "backend")

import gradio as gr
import spaces
import uvicorn
from forensiq.main import app as fastapi_app

@spaces.GPU
def _gpu_warmup():
    return "ForensiQ Backend Ready"

with gr.Blocks() as demo:
    gr.Markdown("# ForensiQ AI Backend API")
    btn = gr.Button("Ping")
    out = gr.Textbox()
    btn.click(_gpu_warmup, outputs=out)

app = gr.mount_gradio_app(fastapi_app, demo, path="/ui")

if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=7860)