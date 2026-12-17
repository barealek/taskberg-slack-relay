from docker.io/library/golang:1.27-alpine as build
workdir /app

copy . .

run CGO_ENABLED=0 go build -o ./relay .

from docker.io/library/alpine:latest
workdir /app

copy --from=build /app/relay /app/relay

cmd ["./relay"]
