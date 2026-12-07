using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Threading.RateLimiting;
using KeyWarden.Api.Data;
using KeyWarden.Api.Services;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.EntityFrameworkCore;
using Microsoft.IdentityModel.Tokens;

var builder = WebApplication.CreateBuilder(args);

// Keep signing material outside source control and reject weak keys before serving requests.
var keySetting = builder.Configuration["Jwt:Key"]
    ?? throw new InvalidOperationException("Set Jwt:Key using user-secrets or an environment variable.");
byte[] signingKey;
try
{
    signingKey = Convert.FromBase64String(keySetting);
}
catch (FormatException exception)
{
    throw new InvalidOperationException("Jwt:Key must be a base64-encoded key of at least 32 bytes.", exception);
}

if (signingKey.Length < 32)
{
    throw new InvalidOperationException("Jwt:Key must be a base64-encoded key of at least 32 bytes.");
}

var issuer = builder.Configuration["Jwt:Issuer"]
    ?? throw new InvalidOperationException("Jwt:Issuer is required.");
var audience = builder.Configuration["Jwt:Audience"]
    ?? throw new InvalidOperationException("Jwt:Audience is required.");
var connectionString = builder.Configuration.GetConnectionString("Default")
    ?? throw new InvalidOperationException("ConnectionStrings:Default is required.");

// AES-256 requires an exact 32-byte key; keep it outside appsettings and source control.
var vaultKeySetting = builder.Configuration["Vault:AesKey"]
    ?? throw new InvalidOperationException("Set Vault:AesKey using user-secrets or an environment variable.");
byte[] vaultKey;
try
{
    vaultKey = Convert.FromBase64String(vaultKeySetting);
}
catch (FormatException exception)
{
    throw new InvalidOperationException("Vault:AesKey must be a base64-encoded 32-byte key.", exception);
}

if (vaultKey.Length != 32)
{
    throw new InvalidOperationException("Vault:AesKey must be a base64-encoded 32-byte key.");
}

// A stable external HMAC key is required to append and verify the audit chain.
var auditKeySetting = builder.Configuration["Audit:HmacKey"]
    ?? throw new InvalidOperationException("Set Audit:HmacKey using user-secrets or an environment variable.");
byte[] auditKey;
try
{
    auditKey = Convert.FromBase64String(auditKeySetting);
}
catch (FormatException exception)
{
    throw new InvalidOperationException("Audit:HmacKey must be a base64-encoded key of at least 32 bytes.", exception);
}

if (auditKey.Length < 32)
{
    throw new InvalidOperationException("Audit:HmacKey must be a base64-encoded key of at least 32 bytes.");
}

builder.Services.AddSingleton(new JwtTokenOptions(issuer, audience, signingKey));
builder.Services.AddSingleton<IEncryptionService>(new AesGcmEncryptionService(vaultKey));
builder.Services.AddSingleton(new AuditKeyOptions(auditKey));
builder.Services.AddDbContext<KeyWardenDbContext>(options => options.UseSqlServer(connectionString));
builder.Services.AddScoped<IAuditService, HmacAuditService>();
builder.Services.AddRateLimiter(options =>
{
    options.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
    options.AddPolicy("AuthLogin", context =>
        RateLimitPartition.GetFixedWindowLimiter(
            context.Connection.RemoteIpAddress?.ToString() ?? "unknown",
            _ => new FixedWindowRateLimiterOptions
            {
                PermitLimit = 10,
                Window = TimeSpan.FromMinutes(1),
                QueueLimit = 0,
                AutoReplenishment = true
            }));
});
builder.Services.AddControllers();
builder.Services.AddEndpointsApiExplorer();
// Swagger's bearer definition makes protected Phase 1 endpoints testable in the UI.
builder.Services.AddSwaggerGen(options =>
{
    options.AddSecurityDefinition("Bearer", new Microsoft.OpenApi.Models.OpenApiSecurityScheme
    {
        Name = "Authorization",
        Type = Microsoft.OpenApi.Models.SecuritySchemeType.Http,
        Scheme = "bearer",
        BearerFormat = "JWT",
        In = Microsoft.OpenApi.Models.ParameterLocation.Header,
        Description = "Enter a JWT bearer token."
    });
    options.AddSecurityRequirement(new Microsoft.OpenApi.Models.OpenApiSecurityRequirement
    {
        {
            new Microsoft.OpenApi.Models.OpenApiSecurityScheme
            {
                Reference = new Microsoft.OpenApi.Models.OpenApiReference
                {
                    Type = Microsoft.OpenApi.Models.ReferenceType.SecurityScheme,
                    Id = "Bearer"
                }
            },
            Array.Empty<string>()
        }
    });
});
builder.Services
    .AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
    .AddJwtBearer(options =>
    {
        options.MapInboundClaims = false;
        options.TokenValidationParameters = new TokenValidationParameters
        {
            ValidateIssuer = true,
            ValidIssuer = issuer,
            ValidateAudience = true,
            ValidAudience = audience,
            ValidateLifetime = true,
            ValidateIssuerSigningKey = true,
            IssuerSigningKey = new SymmetricSecurityKey(signingKey),
            ValidAlgorithms = new[] { SecurityAlgorithms.HmacSha256 },
            ClockSkew = TimeSpan.Zero,
            RoleClaimType = "role",
            NameClaimType = "name"
        };
        options.Events = new JwtBearerEvents
        {
            OnTokenValidated = async context =>
            {
                var subject = context.Principal?.FindFirstValue("sub");
                var tokenRole = context.Principal?.FindFirstValue("role");
                if (!int.TryParse(subject, out var userId) || string.IsNullOrEmpty(tokenRole))
                {
                    context.Fail("The token does not identify a valid user.");
                    return;
                }

                var database = context.HttpContext.RequestServices.GetRequiredService<KeyWardenDbContext>();
                var currentRole = await database.Users
                    .Where(user => user.Id == userId)
                    .Select(user => user.Role)
                    .SingleOrDefaultAsync(context.HttpContext.RequestAborted);

                // Role changes must take effect even while an older token is unexpired.
                if (!string.Equals(currentRole, tokenRole, StringComparison.Ordinal))
                {
                    context.Fail("The account authorization changed. Please sign in again.");
                }
            }
        };
    });
builder.Services.AddAuthorization();

var app = builder.Build();

app.Use(async (context, next) =>
{
    // These headers prevent browsers from MIME-sniffing or framing API responses.
    context.Response.Headers["X-Content-Type-Options"] = "nosniff";
    context.Response.Headers["X-Frame-Options"] = "DENY";
    await next();
});

if (app.Environment.IsDevelopment())
{
    app.UseSwagger();
    app.UseSwaggerUI();

    // Seed only after the developer has applied the database migration.
    await using var scope = app.Services.CreateAsyncScope();
    var database = scope.ServiceProvider.GetRequiredService<KeyWardenDbContext>();
    await DevelopmentAdminSeeder.SeedAsync(database, builder.Configuration, app.Logger);
}

app.UseRouting();
app.UseHttpsRedirection();
app.UseRateLimiter();
app.UseAuthentication();
app.UseAuthorization();
app.MapControllers();
app.Run();

public partial class Program;
