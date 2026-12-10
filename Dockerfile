# Stage 1: Build React + Vite frontend
FROM node:22-alpine AS frontend-builder
WORKDIR /workspace/frontend
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --silent
COPY frontend/ ./
RUN npm run build

# Stage 2: Build & test Java Spring Boot backend
FROM maven:3.9-eclipse-temurin-21 AS backend-builder
WORKDIR /workspace
COPY java/pom.xml java/pom.xml
RUN mvn -f java/pom.xml dependency:go-offline -B
COPY java/ java/
COPY test_dpi.pcap test_dpi.pcap
COPY --from=frontend-builder /workspace/java/src/main/resources/static java/src/main/resources/static
RUN mvn -f java/pom.xml package -B

# Stage 3: Minimal runtime image
FROM eclipse-temurin:21-jre-alpine
WORKDIR /app
COPY --from=backend-builder /workspace/java/target/packet-analyzer-1.0.0.jar /app/app.jar
COPY test_dpi.pcap /app/test_dpi.pcap
EXPOSE 8080
ENTRYPOINT ["java", "-jar", "/app/app.jar"]
