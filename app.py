import sys
sys.path.insert(0, "backend")

import gradio as gr
import spaces
from starlette.routing import Route
from forensiq.main import app as fastapi_app

@spaces.GPU
def _gpu_warmup():
    return "ForensiQ Backend Ready"

with gr.Blocks() as demo:
    gr.Markdown("# ForensiQ AI Backend API")
    btn = gr.Button("Ping")
    out = gr.Textbox()
    btn.click(_gpu_warmup, outputs=out)

demo.launch(
    server_name="0.0.0.0",
    server_port=7860,
    prevent_thread_lock=True,
    ssr_mode=False,
)

async def _fastapi_proxy(request):
    await fastapi_app(request.scope, request.receive, request._send)

for prefix in ["/api/{path:path}", "/docs", "/openapi.json"]:
    demo.app.routes.insert(
        0,
        Route(prefix, _fastapi_proxy, methods=["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS"]),
    )

# Force Starlette/FastAPI to rebuild its compiled router stack after inserting routes
demo.app.middleware_stack = demo.app.build_middleware_stack()

demo.block_thread()