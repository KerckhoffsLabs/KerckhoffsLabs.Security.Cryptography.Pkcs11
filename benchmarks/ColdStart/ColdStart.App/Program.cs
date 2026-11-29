// Cold-start probe: load module -> C_Initialize -> open session + login -> find the private key ->
// one ECDSA Sign -> dispose everything -> exit. Measured as a whole process by ColdStartBenchmarks.
//   ColdStart.App <module path>            the measured run
//   ColdStart.App <module path> --setup    creates the persistent "coldstart" EC key pair on the token
// Token label: PKCS11_BENCH_TOKEN (default "bench"); PIN: PKCS11_BENCH_PIN (throwaway token only).
using KerckhoffsLabs.Security.Cryptography.Pkcs11;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Objects;

if (args.Length == 0)
{
    Console.Error.WriteLine("usage: ColdStart.App <module> [--setup]");
    return 2;
}

string token = Environment.GetEnvironmentVariable("PKCS11_BENCH_TOKEN") ?? "bench";
string pinText = Environment.GetEnvironmentVariable("PKCS11_BENCH_PIN")
                 ?? throw new InvalidOperationException("PKCS11_BENCH_PIN is not set");

using var library = Pkcs11Library.Load(args[0]);
using var pin = new SecurePin(pinText);
using var session = library.GetSlotByTokenLabel(token).OpenLoggedInSession(LoginCredential.FromPin(pin), SessionAccess.ReadWrite);
using var filter = ObjectTemplate.Empty()
    .Attribute(CKA.CKA_CLASS, (ulong)CKO.CKO_PRIVATE_KEY)
    .Label("coldstart")
    .Build();

if (args.Length > 1 && args[1] == "--setup")
{
    using var existing = session.FindKeys(filter);
    if (existing.Count == 0)
        session.GenerateEcSigningKeyPair(label: "coldstart", persistOnToken: true).Dispose();
    return 0;
}

using var keys = session.FindKeys(filter);
if (keys.Count == 0)
{
    Console.Error.WriteLine("no 'coldstart' key; run with --setup first");
    return 3;
}

byte[] hash = new byte[32];
byte[] signature = keys[0].Sign(new Mechanism(CKM.CKM_ECDSA), hash);
return signature.Length > 0 ? 0 : 1;
