FROM eclipse-temurin:11-jdk-jammy

WORKDIR /app

COPY src ./src
COPY entrypoint.sh ./entrypoint.sh

RUN mkdir -p out && find src -name "*.java" > sources.txt && javac -encoding UTF-8 -d out @sources.txt && rm sources.txt
RUN chmod +x entrypoint.sh

EXPOSE 8080

CMD ["./entrypoint.sh"]
