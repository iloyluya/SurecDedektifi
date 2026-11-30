using System.Text.Json;
using System.Text.Json.Serialization;
using SurecDedektifi.Api;
using SurecDedektifi.Investigations;

var builder = WebApplication.CreateBuilder(args);

builder.Services.ConfigureHttpJsonOptions(o =>
{
    o.SerializerOptions.PropertyNamingPolicy = JsonNamingPolicy.CamelCase;
    o.SerializerOptions.Converters.Add(new JsonStringEnumConverter(JsonNamingPolicy.CamelCase));
});

// Vaka dosyaları ilk açılışta üretilip önbelleğe alınır; soruşturmalar bellekte tutulur.
builder.Services.AddSingleton<InvestigationStore>();
builder.Services.AddSingleton<InvestigationService>();

var app = builder.Build();

app.UseForensicErrors();
app.UseDefaultFiles();
app.UseStaticFiles();
app.MapInvestigationApi();

app.Run();
