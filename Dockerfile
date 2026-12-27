FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY config_store.py app.py storage_node.py github_assets.py moderation.py admin_mcp.py admin_oauth.py ./
EXPOSE 8000
CMD ["python","-c","import os,uvicorn; uvicorn.run('app:app', host='0.0.0.0', port=int(os.environ.get('PORT','8000')))"]
