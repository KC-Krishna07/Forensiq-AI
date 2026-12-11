import sys
sys.path.insert(0, "backend")

import gradio as gr
import spaces
from starlette.routing import Mount
from forensiq.main import app as fastapi_app

@spaces.GPU
def _gpu_warmup():
    return "ForensiQ Backend Ready"

with gr.Blocks() as demo:
    gr.Markdown("# ForensiQ AI Backend API")
    btn = gr.Button("Ping")
    out = gr.Textbox()
    btn.click(_gpu_warmup, outputs=out)

demo.launch(server_name="0.0.0.0", server_port=7860, prevent_thread_lock=True)
demo.app.routes.insert(0, Mount("/", app=fastapi_app))
demo.block_thread()