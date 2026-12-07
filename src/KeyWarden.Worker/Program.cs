using KeyWarden.Api.Data;
using KeyWarden.Api.Services;
using KeyWarden.Worker;
using Microsoft.EntityFrameworkCore;

var builder = Host.CreateApplicationBuilder(args);

var connectionString = builder.Configuration.GetConnectionString("Default")
    ?? throw new InvalidOperationException("ConnectionStrings:Default is required.");
var hmacKeySetting = builder.Configuration["Audit:HmacKey"]
    ?? throw new InvalidOperationException("Set Audit:HmacKey using user-secrets or an environment variable.");
byte[] hmacKey;
try
{
    hmacKey = Convert.FromBase64String(hmacKeySetting);
}
catch (FormatException exception)
{
    throw new InvalidOperationException("Audit:HmacKey must be a base64-encoded key of at least 32 bytes.", exception);
}

if (hmacKey.Length < 32)
{
    throw new InvalidOperationException("Audit:HmacKey must be a base64-encoded key of at least 32 bytes.");
}

builder.Services.AddSingleton(new AuditKeyOptions(hmacKey));
builder.Services.AddDbContext<KeyWardenDbContext>(options => options.UseSqlServer(connectionString));
builder.Services.AddScoped<IAuditService, HmacAuditService>();
builder.Services.AddHostedService<ExpiredAccessWorker>();
var host = builder.Build();
await host.RunAsync();
