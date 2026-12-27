FROM golang:1.26-alpine AS build
WORKDIR /src
COPY go.mod *.go ./
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /est-server .

FROM alpine:3.20
COPY --from=smallstep/step-ca:0.28.4 /usr/local/bin/step /usr/local/bin/step
COPY --from=build /est-server /usr/local/bin/est-server
CMD ["est-server"]
