using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Internal;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Objects;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fakes.Modules;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Unit.Objects;

/// <summary>
/// A template's attributes disposed on another thread while the native call that was lent them is in flight. The
/// module must read the caller's bytes, not memory zeroed and freed under it (a wrong key imported, or a fault inside
/// the module), and the buffers are freed once the call has returned. Deterministic: the disposal runs from inside the
/// fake module's <c>C_CreateObject</c>.
/// </summary>
[Collection(FakeModuleCollection.Name)]
public sealed class TemplateLeaseNativeCallTests : IDisposable
{
    private static readonly byte[] Value = [0x10, 0x32, 0x54, 0x76, 0x98, 0xBA, 0xDC, 0xFE, 0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF];

    private readonly LoginTokenModule _module = new();
    private readonly Pkcs11Library _library;

    public TemplateLeaseNativeCallTests() => _library = _module.Load();

    public void Dispose()
    {
        _library.Dispose();
        _module.Dispose();
    }

    [Fact]
    public void CreateObject_TemplateDisposedDuringTheCall_ModuleReadsTheBytes_FreedAfter()
    {
        using Pkcs11Session session = Assert.Single(_library.GetSlotList()).OpenSession(SessionAccess.ReadWrite);
        var objectClass = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_DATA);
        var value = new ObjectAttribute(CKA.CKA_VALUE, Value);
        var label = new ObjectAttribute(CKA.CKA_LABEL, "lent");
        ObjectAttribute[] template = [objectClass, value, label];
        _module.DuringCreateObject = () =>
        {
            _module.DuringCreateObject = null;
            var disposing = new Thread(() =>
            {
                foreach (ObjectAttribute attribute in template)
                    attribute.Dispose();
            });
            disposing.Start();
            Assert.True(disposing.Join(TimeSpan.FromSeconds(30)));
            Assert.False(ObjectAttributeLifetimeTests.BufferOf(value).IsClosed);
        };

        ObjectHandle created = session.Core.CreateObject([.. template]);

        using ReadOnlyDisposableList<ObjectAttribute> stored = session.Core.GetAttributeValue(created, [CKA.CKA_VALUE, CKA.CKA_LABEL]);
        Assert.Equal(Value, stored[0].GetValueAsByteArray());
        Assert.Equal("lent", stored[1].GetValueAsString());
        Assert.All(template, attribute => Assert.True(ObjectAttributeLifetimeTests.BufferOf(attribute).IsClosed));
    }

    // A template disposed before the call is refused before the module: nothing is sent.
    [Fact]
    public void CreateObject_TemplateDisposedBefore_RefusedBeforeTheModule()
    {
        using Pkcs11Session session = Assert.Single(_library.GetSlotList()).OpenSession(SessionAccess.ReadWrite);
        using var objectClass = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_DATA);
        var value = new ObjectAttribute(CKA.CKA_VALUE, Value);
        value.Dispose();
        int created = _module.CreatedObjects.Count;

        Assert.Throws<ObjectDisposedException>(() => session.Core.CreateObject([objectClass, value]));

        Assert.Equal(created, _module.CreatedObjects.Count);
    }
}
