FROM node:22-bookworm-slim

RUN npm install --prefix /opt --ignore-scripts @aws-sdk/client-s3@3 @aws-sdk/client-sqs@3

WORKDIR /opt/mail
COPY package.json package-lock.json ./
RUN npm ci --omit=dev --ignore-scripts
COPY index.js ./
COPY lib/ ./lib/
COPY archive/ ./archive/
COPY preview/ ./preview/
