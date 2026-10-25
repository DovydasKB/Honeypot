FROM python:3.9-slim
WORKDIR /app
RUN pip install --no-cache-dir flask
COPY . /app
EXPOSE 8000
CMD ["python", "app.py"]