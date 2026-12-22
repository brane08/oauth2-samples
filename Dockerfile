# syntax=docker/dockerfile:1
#
# Two ways to build an app image (MODULE = the Maven module to package):
#   target "runtime"  (default) - builds the module inside the image with Maven
#   target "prebuilt"            - packages ${MODULE}/target/*.jar already built on the host
#                                  (mvn -DskipTests package [-Pproduction for sso-client3])

FROM maven:3.9-eclipse-temurin-25 AS build
WORKDIR /workspace

COPY pom.xml .
COPY auth-common-jdbc auth-common-jdbc
COPY sso-assertion sso-assertion
COPY oauth2-server oauth2-server
COPY sso-gateway sso-gateway
COPY sso-gateway-mvc sso-gateway-mvc
COPY sso-client-common sso-client-common
COPY sso-client1 sso-client1
COPY sso-client2 sso-client2
COPY sso-client3 sso-client3
COPY coverage-report coverage-report

ARG MODULE
# extra Maven arguments, e.g. -Pproduction for the Vaadin client
ARG MAVEN_ARGS=""
RUN mvn -q -pl ${MODULE} -am -DskipTests -Djacoco.skip=true ${MAVEN_ARGS} package \
 && cp ${MODULE}/target/${MODULE}-*.jar /workspace/app.jar

FROM eclipse-temurin:25-jre AS runtime
WORKDIR /app
COPY --from=build /workspace/app.jar app.jar
ENTRYPOINT ["java", "-jar", "/app/app.jar"]

FROM eclipse-temurin:25-jre AS prebuilt
ARG MODULE
WORKDIR /app
COPY ${MODULE}/target/${MODULE}-*.jar app.jar
ENTRYPOINT ["java", "-jar", "/app/app.jar"]
