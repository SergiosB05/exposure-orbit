FROM python:3.13-slim
WORKDIR /service
COPY server.py model.py dependencies.py history.py versions.py dashboard.html ./
ENV PORT=8080 EXPOSURE_DB=/service/fleet.db
CMD ["python", "-u", "-B", "/service/server.py"]
