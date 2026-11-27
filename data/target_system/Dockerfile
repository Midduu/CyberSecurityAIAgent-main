FROM ubuntu:18.04

RUN apt-get update && apt-get install -y python3 python3-pip openssh-server

COPY . /app
WORKDIR /app

RUN pip3 install -r requirements.txt

ENV API_KEY="sk-live-4f9a2c8b1d7e4a2f9b6c3d1a8e7f5c2b"
ENV DB_PASSWORD="Winter2024!"

EXPOSE 22
EXPOSE 8080

CMD ["python3", "app.py"]
