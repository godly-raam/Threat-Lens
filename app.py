import os

import gradio as gr
import spaces
import uvicorn

from main import app as fastapi_app


# Required by Hugging Face ZeroGPU to pass the startup health check.
@spaces.GPU
def gpu_keepalive():
    return True


with gr.Blocks(title="Threat Lens API") as demo:
    gr.Markdown("## Threat Lens Multi-Vector Threat Detection Engine API")
    gr.Markdown("FastAPI backend is active. Interactive Swagger docs: [/docs](/docs)")

app = gr.mount_gradio_app(fastapi_app, demo, path="/gradio")

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 7860))
    uvicorn.run(app, host="0.0.0.0", port=port)
