# 默认 Docker Hub；国内可在 build 时指定镜像：
# docker compose build --build-arg BASE_IMAGE=docker.1ms.run/library/python:3.12-slim
ARG BASE_IMAGE=python:3.12-slim
FROM ${BASE_IMAGE}

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt -i https://pypi.tuna.tsinghua.edu.cn/simple
COPY . .
RUN mkdir -p data/uploads

EXPOSE 8000

# ── 生产部署：多 worker，充分利用多核 CPU ──
# 可通过环境变量 WORKERS 调整（默认 4，适用于 4C8G 服务器）
# 小团队部署（6-10人）：2-4 workers 即可
# 内存受限时可降到 1-2
ENV WORKERS=4
CMD ["sh", "-c", "uvicorn app.main:app --host 0.0.0.0 --port 8000 --workers ${WORKERS} --limit-concurrency 50 --timeout-keep-alive 30"]
