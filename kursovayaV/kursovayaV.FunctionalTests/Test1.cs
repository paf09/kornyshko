using System.Net;
using System.Net.Http.Json;
using Microsoft.AspNetCore.Mvc.Testing;

namespace kursovayaV.FunctionalTests;

[TestClass]
public sealed class ApiFunctionalTests
{
    private WebApplicationFactory<Program> _factory = null!;
    private HttpClient _client = null!;
    private string _dbPath = null!;

    [TestInitialize]
    public void TestInitialize()
    {
        _dbPath = Path.Combine(Path.GetTempPath(), $"kursovayaV-tests-{Guid.NewGuid():N}.db");
        Environment.SetEnvironmentVariable("KURSOVAYAV_DB_PATH", _dbPath);

        _factory = new WebApplicationFactory<Program>();
        _client = _factory.CreateClient();
    }

    [TestCleanup]
    public void TestCleanup()
    {
        _client.Dispose();
        _factory.Dispose();

        Environment.SetEnvironmentVariable("KURSOVAYAV_DB_PATH", null);

        if (File.Exists(_dbPath))
        {
            try
            {
                File.Delete(_dbPath);
            }
            catch
            {
                // игнорируем, чтобы cleanup не падал на блокировках ОС
            }
        }
    }

    [TestMethod]
    public async Task Register_Then_Login_Should_Succeed()
    {
        var (username, password) = NewUser();

        var register = await _client.PostAsJsonAsync("/register", new RegisterRequest(username, password));
        Assert.AreEqual(HttpStatusCode.OK, register.StatusCode);

        var login = await _client.PostAsJsonAsync("/login", new LoginRequest(username, password));
        Assert.AreEqual(HttpStatusCode.OK, login.StatusCode);
    }

    [TestMethod]
    public async Task Encrypt_Then_Decrypt_Should_RoundTrip_Exact_Text()
    {
        var (username, password) = NewUser();
        await RegisterAndLoginAsync(username, password);

        const string rowKey = "ZEBRA";     // R=5
        const string columnKey = "CIPHER"; // C=6 => N=30
        const string plainInput = "HELLO WORLD";

        var encryptResponse = await _client.PostAsJsonAsync("/encrypt",
            new EncryptRequest(username, password, plainInput, rowKey, columnKey));

        Assert.AreEqual(HttpStatusCode.OK, encryptResponse.StatusCode);
        var enc = await encryptResponse.Content.ReadFromJsonAsync<EncryptResponse>();
        Assert.IsNotNull(enc);
        Assert.IsGreaterThan(0L, enc!.HistoryId);
        Assert.AreEqual(rowKey.Length * columnKey.Length, enc.ResultText.Length);

        var decryptResponse = await _client.PostAsJsonAsync("/decrypt",
            new EncryptRequest(username, password, enc.ResultText, rowKey, columnKey));

        Assert.AreEqual(HttpStatusCode.OK, decryptResponse.StatusCode);
        var dec = await decryptResponse.Content.ReadFromJsonAsync<EncryptResponse>();
        Assert.IsNotNull(dec);
        Assert.AreEqual(plainInput, dec!.ResultText);
    }

    [TestMethod]
    public async Task Encrypt_Should_Be_Stored_In_History()
    {
        var (username, password) = NewUser();
        await RegisterAndLoginAsync(username, password);

        const string rowKey = "ZEBRA";
        const string columnKey = "CIPHER";
        const string plainInput = "HELLO WORLD";

        var encryptResponse = await _client.PostAsJsonAsync("/encrypt",
            new EncryptRequest(username, password, plainInput, rowKey, columnKey));

        Assert.AreEqual(HttpStatusCode.OK, encryptResponse.StatusCode);
        var enc = await encryptResponse.Content.ReadFromJsonAsync<EncryptResponse>();
        Assert.IsNotNull(enc);

        var history = await GetHistoryAsync(username, password);
        var item = history.SingleOrDefault(x => x.Id == enc!.HistoryId);
        Assert.IsNotNull(item);
        Assert.AreEqual(plainInput, item!.PlainText);
        Assert.AreEqual(enc.ResultText, item.CipherText);
        Assert.AreEqual(rowKey, item.RowKey);
        Assert.AreEqual(columnKey, item.ColumnKey);
    }

    [TestMethod]
    public async Task Edit_History_Should_Update_Entry()
    {
        var (username, password) = NewUser();
        await RegisterAndLoginAsync(username, password);

        const string rowKey = "ZEBRA";
        const string columnKey = "CIPHER";
        const string plainInput = "HELLO WORLD";

        var encryptResponse = await _client.PostAsJsonAsync("/encrypt",
            new EncryptRequest(username, password, plainInput, rowKey, columnKey));
        var enc = await encryptResponse.Content.ReadFromJsonAsync<EncryptResponse>();
        Assert.IsNotNull(enc);

        const string newPlain = "UPDATED PLAIN";
        const string newCipher = "UPDATED CIPHER";

        var editResponse = await _client.PutAsJsonAsync("/history",
            new EditHistoryRequest(username, password, enc!.HistoryId, newPlain, newCipher));
        Assert.AreEqual(HttpStatusCode.OK, editResponse.StatusCode);

        var history = await GetHistoryAsync(username, password);
        var item = history.SingleOrDefault(x => x.Id == enc.HistoryId);
        Assert.IsNotNull(item);
        Assert.AreEqual(newPlain, item!.PlainText);
        Assert.AreEqual(newCipher, item.CipherText);
    }

    [TestMethod]
    public async Task History_With_Wrong_Password_Should_Fail()
    {
        var (username, password) = NewUser();
        await RegisterAndLoginAsync(username, password);

        var response = await _client.GetAsync($"/history?username={Uri.EscapeDataString(username)}&password=wrong");
        Assert.AreEqual(HttpStatusCode.BadRequest, response.StatusCode);
    }

    private static (string username, string password) NewUser()
        => ($"user_{Guid.NewGuid():N}", $"pass_{Guid.NewGuid():N}");

    private async Task RegisterAndLoginAsync(string username, string password)
    {
        var register = await _client!.PostAsJsonAsync("/register", new RegisterRequest(username, password));
        Assert.AreEqual(HttpStatusCode.OK, register.StatusCode);

        var login = await _client.PostAsJsonAsync("/login", new LoginRequest(username, password));
        Assert.AreEqual(HttpStatusCode.OK, login.StatusCode);
    }

    private async Task<List<HistoryItemDto>> GetHistoryAsync(string username, string password)
    {
        var response = await _client!.GetAsync(
            $"/history?username={Uri.EscapeDataString(username)}&password={Uri.EscapeDataString(password)}");

        Assert.AreEqual(HttpStatusCode.OK, response.StatusCode);
        return await response.Content.ReadFromJsonAsync<List<HistoryItemDto>>() ?? new List<HistoryItemDto>();
    }

    private sealed record RegisterRequest(string Username, string Password);
    private sealed record LoginRequest(string Username, string Password);
    private sealed record EncryptRequest(string Username, string Password, string Text, string RowKey, string ColumnKey);
    private sealed record EncryptResponse(long HistoryId, string ResultText);
    private sealed record HistoryItemDto(long Id, string PlainText, string CipherText, string RowKey, string ColumnKey, string CreatedAt);
    private sealed record EditHistoryRequest(string Username, string Password, long EntryId, string? NewPlainText, string? NewCipherText);
}
