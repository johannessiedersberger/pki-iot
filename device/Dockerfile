FROM alpine:3.20
RUN apk add --no-cache curl openssl mosquitto-clients
COPY provision.sh enroll.sh /
CMD ["/bin/sh", "/enroll.sh"]
