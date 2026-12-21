using System;
using Microsoft.AspNetCore.Cors.Infrastructure;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Soenneker.Tests.Unit;

namespace Soenneker.Extensions.ServiceCollection.Tests;

public sealed class ServiceCollectionsExtensionTests : UnitTest
{
    [Test]
    public void WildcardsAllowAnyOriginAndMethodWithoutCredentials()
    {
        CorsPolicy policy = ResolvePolicy("*", "*", false);
        if (!policy.AllowAnyOrigin || !policy.AllowAnyMethod || !policy.AllowAnyHeader || policy.SupportsCredentials)
            throw new InvalidOperationException("Unexpected wildcard CORS policy.");
    }

    [Test]
    public void SignalRRejectsWildcardAndAllowsOnlyConfiguredOrigins()
    {
        Assert.Throws<InvalidOperationException>(() => ResolvePolicy("*", "*", true));
        CorsPolicy policy = ResolvePolicy(" https://example.org ; https://example.net ", "GET, POST", true);
        if (!policy.SupportsCredentials || policy.AllowAnyOrigin || policy.AllowAnyMethod ||
            !policy.Origins.Contains("https://example.org") || !policy.Methods.Contains("POST"))
            throw new InvalidOperationException("Unexpected SignalR CORS policy.");
    }

    private static CorsPolicy ResolvePolicy(string origins, string methods, bool signalR)
    {
        IConfiguration config = new ConfigurationBuilder().AddInMemoryCollection().Build();
        config["CorsPolicy:Origins"] = origins;
        config["CorsPolicy:Methods"] = methods;
        var services = new Microsoft.Extensions.DependencyInjection.ServiceCollection();
        services.AddDefaultCorsPolicy(config, signalR);
        using var provider = services.BuildServiceProvider();
        CorsOptions options = provider.GetRequiredService<IOptions<CorsOptions>>().Value;
        return options.GetPolicy(options.DefaultPolicyName)!;
    }

    [Test]
    public void Certificate_forwarding_keeps_default_and_custom_headers_independent()
    {
        foreach (string name in new[] { "X-ARR-ClientCert", "X-Custom", "X-ARR-ClientCert" })
        {
            var services = new global::Microsoft.Extensions.DependencyInjection.ServiceCollection();
            services.AddArrClientCertForwarding(name);
            using var provider = services.BuildServiceProvider();
            var options = provider.GetRequiredService<IOptions<Microsoft.AspNetCore.HttpOverrides.CertificateForwardingOptions>>().Value;
            if (options.CertificateHeader != name || options.HeaderConverter(" ") != null || options.HeaderConverter("%%%") != null)
                throw new InvalidOperationException("Unexpected forwarding configuration.");
        }
    }
}
