# LLM Firewall Agent — container image
FROM python:3.11-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1 \
    FIREWALL_APP_HOST=0.0.0.0 \
    FIREWALL_APP_PORT=7860

WORKDIR /app

# Install dependencies first (better layer caching).
COPY requirements.txt .
RUN pip install --upgrade pip && pip install -r requirements.txt

# Copy the project.
COPY . .

# Generate data and train the ML baseline at build time so the image is
# demo-ready out of the box (fully offline).
RUN python data/generate_dataset.py && \
    PYTHONPATH=. python -m firewall.tools.ml_classify

EXPOSE 7860

# Default: run the Gradio app. The LLM layer stays optional; set
# FIREWALL_OLLAMA_URL to point at an Ollama service to enable it.
CMD ["python", "app.py"]
