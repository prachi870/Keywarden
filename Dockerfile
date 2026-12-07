FROM mcr.microsoft.com/dotnet/sdk:8.0 AS build
WORKDIR /source

COPY src/KeyWarden.Api/KeyWarden.Api.csproj src/KeyWarden.Api/
COPY src/KeyWarden.Worker/KeyWarden.Worker.csproj src/KeyWarden.Worker/
RUN dotnet restore src/KeyWarden.Api/KeyWarden.Api.csproj
RUN dotnet restore src/KeyWarden.Worker/KeyWarden.Worker.csproj

COPY src/ src/
RUN dotnet publish src/KeyWarden.Api/KeyWarden.Api.csproj -c Release -o /publish/api --no-restore
RUN dotnet publish src/KeyWarden.Worker/KeyWarden.Worker.csproj -c Release -o /publish/worker --no-restore

FROM mcr.microsoft.com/dotnet/aspnet:8.0 AS runtime
WORKDIR /app

FROM runtime AS api
ENV ASPNETCORE_HTTP_PORTS=8080
EXPOSE 8080
COPY --from=build /publish/api .
USER $APP_UID
ENTRYPOINT ["dotnet", "KeyWarden.Api.dll"]

FROM runtime AS worker
COPY --from=build /publish/worker .
USER $APP_UID
ENTRYPOINT ["dotnet", "KeyWarden.Worker.dll"]
