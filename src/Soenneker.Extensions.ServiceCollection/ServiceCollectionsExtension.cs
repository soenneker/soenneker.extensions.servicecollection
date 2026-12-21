using System.Diagnostics.CodeAnalysis;
using Asp.Versioning;
using Microsoft.AspNetCore.Cors.Infrastructure;
using Microsoft.AspNetCore.HttpOverrides;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Soenneker.Extensions.String;
using System;
using System.Buffers;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json.Serialization;

namespace Soenneker.Extensions.ServiceCollection;

/// <summary>
/// A collection of helpful IServiceCollection extension methods
/// </summary>
public static class ServiceCollectionsExtension
{
    private const string _defaultArrClientCertHeader = "X-ARR-ClientCert";
    private static readonly string[] _wildcard = ["*"];
    private const string _apiVersionHeaderName = "api-version";

    /// <summary>
    /// Adds json serializer options
    /// </summary>
    [RequiresUnreferencedCode("ASP.NET Core MVC does not support trimming or Native AOT.")]
    public static void AddControllersWithDefaultJsonOptions(this IServiceCollection services)
    {
        services.AddControllers()
                .AddJsonOptions(jsonOptions =>
                {
                    jsonOptions.JsonSerializerOptions.DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull;
                });
    }

    /// <summary>
    /// Registers the library's default CORS policy from configuration, optionally enabling SignalR-compatible credentials.
    /// </summary>
    /// <param name="services">The service collection to update.</param>
    /// <param name="configuration">The configuration containing allowed CORS origins.</param>
    /// <param name="signalR">True to allow credentials for SignalR scenarios.</param>
    public static void AddDefaultCorsPolicy(this IServiceCollection services, IConfiguration configuration, bool signalR = false)
    {
        var originsRaw = configuration["CorsPolicy:Origins"];
        var methodsRaw = configuration["CorsPolicy:Methods"];

        if (!signalR && originsRaw == "*" && methodsRaw == "*")
        {
            services.AddCors(static options => options.AddDefaultPolicy(static policy =>
                policy.AllowAnyOrigin().AllowAnyMethod().AllowAnyHeader()));
            return;
        }

        RegisterCors(services, originsRaw, methodsRaw, signalR);
    }

    private static void RegisterCors(IServiceCollection services, string? originsRaw, string? methodsRaw, bool signalR)
    {
        string[]? originArray = originsRaw == "*" ? _wildcard : originsRaw?.SplitTrimmedNonEmpty(';');
        string[]? methodArray = methodsRaw == "*" ? _wildcard : methodsRaw?.SplitTrimmedNonEmpty(',');

        services.AddCors(options =>
        {
            var builder = new CorsPolicyBuilder();
            bool hasOrigins = originArray is { Length: > 0 };
            bool hasMethods = methodArray is { Length: > 0 };

            if (!hasOrigins)
                throw new InvalidOperationException("CorsPolicy:Origins must contain at least one origin.");

            if (!hasMethods)
                throw new InvalidOperationException("CorsPolicy:Methods must contain at least one method.");

            bool allowAnyOrigin = originArray!.Length == 1 && originArray[0] == "*";
            bool allowAnyMethod = methodArray!.Length == 1 && methodArray[0] == "*";

            if (signalR)
            {
                // SignalR + credentials requires explicit origins (no AllowAnyOrigin).
                if (allowAnyOrigin)
                    throw new InvalidOperationException("CorsPolicy:Origins cannot be '*' when signalR=true because credentials require explicit origins.");

                builder.WithOrigins(originArray)
                       .AllowCredentials();
            }
            else if (allowAnyOrigin)
                builder.AllowAnyOrigin();
            else
                builder.WithOrigins(originArray);

            if (allowAnyMethod)
                builder.AllowAnyMethod();
            else
                builder.WithMethods(methodArray);

            builder.AllowAnyHeader();
            options.AddDefaultPolicy(builder.Build());
        });
    }

    /// <summary>
    /// Configures versioning.
    /// </summary>
    /// <param name="services">The service collection.</param>
    public static void ConfigureVersioning(this IServiceCollection services)
    {
        services.AddApiVersioning(o =>
                {
                    o.DefaultApiVersion = new ApiVersion(1, 0);
                    o.ApiVersionReader = new HeaderApiVersionReader(_apiVersionHeaderName);
                    o.AssumeDefaultVersionWhenUnspecified = true;
                })
                .AddMvc();
    }

    /// <summary>
    /// Adds certificate forwarding that reads a base64-encoded DER cert from a header (default: "X-ARR-ClientCert").
    /// </summary>
    /// <returns>Adds certificate forwarding that reads a base64-encoded DER cert from a header (default: "X-ARR-ClientCert").</returns>
    public static IServiceCollection AddArrClientCertForwarding(this IServiceCollection services, string headerName = _defaultArrClientCertHeader)
    {
        if (headerName == _defaultArrClientCertHeader)
            return services.AddCertificateForwarding(static options => ConfigureForwarding(options, _defaultArrClientCertHeader));

        return AddCustomHeader(services, headerName);
    }

    private static IServiceCollection AddCustomHeader(IServiceCollection services, string headerName) =>
        services.AddCertificateForwarding(options => ConfigureForwarding(options, headerName));

    private static void ConfigureForwarding(CertificateForwardingOptions options, string headerName)
    {
        options.CertificateHeader = headerName;
        options.HeaderConverter = static headerValue =>
        {
            if (headerValue.IsNullOrWhiteSpace())
                return null;

            // Exact-ish max decoded length:
            // (len/4)*3 minus padding (0..2). Handles typical "=" / "==" endings.
            int len = headerValue.Length;
            int padding = len != 0 && headerValue[len - 1] == '='
                ? len > 1 && headerValue[len - 2] == '=' ? 2 : 1
                : 0;

            int maxDecoded = len / 4 * 3 - padding;
            if (maxDecoded <= 0)
                return null;

            byte[] rented = ArrayPool<byte>.Shared.Rent(maxDecoded);

            try
            {
                if (!Convert.TryFromBase64String(headerValue, rented, out int written) || written <= 0)
                    return null;

                return X509CertificateLoader.LoadCertificate(rented.AsSpan(0, written));
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(rented);
            }
        };
    }
}
