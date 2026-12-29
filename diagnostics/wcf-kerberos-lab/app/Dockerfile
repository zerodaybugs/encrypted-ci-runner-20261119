FROM mcr.microsoft.com/dotnet/sdk:11.0.101
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends krb5-user && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY KerberosCbtLab.csproj ./
RUN dotnet restore KerberosCbtLab.csproj
COPY Program.cs ./
RUN dotnet publish KerberosCbtLab.csproj -c Release -o /app
COPY krb5.conf /app/krb5.conf
COPY run-lab.sh /app/run-lab.sh
RUN chmod 700 /app/run-lab.sh
ENTRYPOINT ["/app/run-lab.sh"]
