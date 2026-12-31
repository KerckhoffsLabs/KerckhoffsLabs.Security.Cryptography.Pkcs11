using KerckhoffsLabs.Runtime.InteropServices;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Exceptions;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Internal;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Native;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Objects;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fakes.Modules;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Unit.Internal;

/// <summary>
/// Hermetic coverage for the object-management surface of <see cref="Pkcs11SessionCore"/>:
/// copy/size, the find pagination loop (<c>FindAllObjects</c> spans more than one
/// <c>C_FindObjects</c> page), the get/set-attribute argument guards, the non-fatal
/// CKR_ATTRIBUTE_SENSITIVE handling in <c>GetAttributeValue</c>, and CKR-&gt;exception mapping.
/// Driven through a <see cref="FakeModule"/> behind the real loader so the loop and sentinel branches
/// are pinned deterministically rather than relying on a backend's object population.
/// </summary>
[Collection(FakeModuleCollection.Name)]
public sealed class Pkcs11SessionCoreObjectsTests
{
    private const ulong SessionId = 11;

    // === CopyObject / GetObjectSize =========================================

    private sealed class ObjectFake : SessionTestModule
    {
        public CKR CopyRv = CKR.CKR_OK, SizeRv = CKR.CKR_OK, SetAttrRv = CKR.CKR_OK;
        public ulong CopiedId = 0x99;
        public readonly ulong SizeBytes = 128;

        protected override CKR C_CopyObject(NativeCULong session, NativeCULong objectId, CK_ATTRIBUTE[] template, ref NativeCULong newObjectId)
        { newObjectId = (NativeCULong)CopiedId; return CopyRv; }
        protected override CKR C_GetObjectSize(NativeCULong session, NativeCULong objectId, ref NativeCULong size)
        { size = (NativeCULong)SizeBytes; return SizeRv; }
        protected override CKR C_SetAttributeValue(NativeCULong session, NativeCULong objectId, CK_ATTRIBUTE[] template)
            => SetAttrRv;
    }


    [Fact]
    public void CopyObject_Ok_ReturnsNewHandle()
    {
        using var fake = new ObjectFake { CopiedId = 0x1234 };
        using var s = fake.CreateSession(SessionId);
        Assert.Equal(0x1234UL, s.CopyObject(new ObjectHandle(1), []).ObjectId);
    }

    [Fact]
    public void CopyObject_Error_Throws()
    {
        using var fake = new ObjectFake { CopyRv = CKR.CKR_OBJECT_HANDLE_INVALID };
        using var s = fake.CreateSession(SessionId);
        Assert.ThrowsAny<Pkcs11Exception>(() => s.CopyObject(new ObjectHandle(1), []));
    }

    [Fact]
    public void GetObjectSize_Error_Throws()
    {
        using var fake = new ObjectFake { SizeRv = CKR.CKR_INFORMATION_SENSITIVE };
        using var s = fake.CreateSession(SessionId);
        Assert.ThrowsAny<Pkcs11Exception>(() => s.GetObjectSize(new ObjectHandle(1)));
    }

    // === CopyObject of an always-authenticate key ============================

    /// <summary>
    /// The original (handle 1) answers <see cref="AlwaysAuthenticate"/> for <c>CKA_ALWAYS_AUTHENTICATE</c>, or
    /// <see cref="ReadRv"/> when that is not CKR_OK; <see cref="Copies"/> counts the <c>C_CopyObject</c> calls that reach it.
    /// </summary>
    private sealed class AlwaysAuthenticateCopyFake : SessionTestModule
    {
        public CKR ReadRv = CKR.CKR_OK;
        public byte AlwaysAuthenticate = 1;
        public int Copies;

        protected override CKR C_CopyObject(NativeCULong session, NativeCULong objectId, CK_ATTRIBUTE[] template, ref NativeCULong newObjectId)
        { Copies++; newObjectId = (NativeCULong)0x99UL; return CKR.CKR_OK; }

        protected override unsafe CKR C_GetAttributeValue(NativeCULong session, NativeCULong objectHandle, Span<CK_ATTRIBUTE> template)
        {
            if (ReadRv != CKR.CKR_OK)
            {
                template[0].valueLen = NativeCULong.MaxValue;
                return ReadRv;
            }
            if (template[0].value != IntPtr.Zero)
                *(byte*)template[0].value = AlwaysAuthenticate;
            template[0].valueLen = (NativeCULong)1UL;
            return CKR.CKR_OK;
        }
    }

    // CKA_ALWAYS_AUTHENTICATE "may only be set to CK_TRUE when CKA_PRIVATE is also CK_TRUE" (PKCS#11 v3.2 §4.10), so a
    // copy template that makes such a key public is inconsistent (§5.7.2): the library refuses it before the token sees it.
    [Fact]
    public void CopyObject_MakingAnAlwaysAuthenticateKeyPublic_IsRefusedBeforeTheToken()
    {
        using var fake = new AlwaysAuthenticateCopyFake();
        using var s = fake.CreateSession(SessionId);
        using var attrPublic = new ObjectAttribute(CKA.CKA_PRIVATE, false);

        var ex = Assert.ThrowsAny<Pkcs11Exception>(() => s.CopyObject(new ObjectHandle(1), [attrPublic]));

        Assert.Equal(CKR.CKR_TEMPLATE_INCONSISTENT, ex.ReturnValue);
        Assert.Equal(Pkcs11ErrorOrigin.Library, ex.Origin);
        Assert.Equal(0, fake.Copies);
    }

    // Every CKA_PRIVATE entry counts: an earlier TRUE does not hide a later FALSE.
    [Fact]
    public void CopyObject_APublicEntryAfterAPrivateOne_IsStillRefused()
    {
        using var fake = new AlwaysAuthenticateCopyFake();
        using var s = fake.CreateSession(SessionId);
        using var attrPrivate = new ObjectAttribute(CKA.CKA_PRIVATE, true);
        using var attrPublic = new ObjectAttribute(CKA.CKA_PRIVATE, false);

        var ex = Assert.ThrowsAny<Pkcs11Exception>(() => s.CopyObject(new ObjectHandle(1), [attrPrivate, attrPublic]));

        Assert.Equal(CKR.CKR_TEMPLATE_INCONSISTENT, ex.ReturnValue);
        Assert.Equal(Pkcs11ErrorOrigin.Library, ex.Origin);
        Assert.Equal(0, fake.Copies);
    }

    // A key without CKA_ALWAYS_AUTHENTICATE may be made public in a copy (§4.4); so may an object that lacks the
    // attribute or will not reveal it, which the token judges.
    [Theory]
    [InlineData(CKR.CKR_OK)]
    [InlineData(CKR.CKR_ATTRIBUTE_TYPE_INVALID)]
    [InlineData(CKR.CKR_ATTRIBUTE_SENSITIVE)]
    public void CopyObject_MakingAnotherObjectPublic_ReachesTheToken(CKR read)
    {
        using var fake = new AlwaysAuthenticateCopyFake { AlwaysAuthenticate = 0, ReadRv = read };
        using var s = fake.CreateSession(SessionId);
        using var attrPublic = new ObjectAttribute(CKA.CKA_PRIVATE, false);

        Assert.Equal(0x99UL, s.CopyObject(new ObjectHandle(1), [attrPublic]).ObjectId);
        Assert.Equal(1, fake.Copies);
        Assert.Equal(1, fake.CallCount("C_GetAttributeValue"));
    }

    // A template that keeps the copy private, or also clears CKA_ALWAYS_AUTHENTICATE, is the token's to judge, and
    // costs no read.
    [Theory]
    [InlineData(true, false)]
    [InlineData(false, true)]
    public void CopyObject_AConsistentTemplate_ReachesTheTokenWithoutARead(bool keepsPrivate, bool clearsAlwaysAuthenticate)
    {
        using var fake = new AlwaysAuthenticateCopyFake();
        using var s = fake.CreateSession(SessionId);
        using var attrPrivate = new ObjectAttribute(CKA.CKA_PRIVATE, keepsPrivate);
        using var attrAlwaysAuth = new ObjectAttribute(CKA.CKA_ALWAYS_AUTHENTICATE, false);
        List<ObjectAttribute> template = clearsAlwaysAuthenticate ? [attrPrivate, attrAlwaysAuth] : [attrPrivate];

        Assert.Equal(0x99UL, s.CopyObject(new ObjectHandle(1), template).ObjectId);
        Assert.Equal(1, fake.Copies);
        Assert.Equal(0, fake.CallCount("C_GetAttributeValue"));
    }

    // === SetAttributeValue ==================================================

    [Fact]
    public void SetAttributeValue_Ok_DoesNotThrow()
    {
        using var fake = new ObjectFake();
        using var s = fake.CreateSession(SessionId);
        List<ObjectAttribute> attrs = [new ObjectAttribute(CKA.CKA_LABEL, "x")];
        Assert.Null(Record.Exception(() => s.SetAttributeValue(new ObjectHandle(1), attrs)));
    }

    [Fact]
    public void SetAttributeValue_Error_Throws()
    {
        using var fake = new ObjectFake { SetAttrRv = CKR.CKR_ATTRIBUTE_READ_ONLY };
        using var s = fake.CreateSession(SessionId);
        List<ObjectAttribute> attrs = [new ObjectAttribute(CKA.CKA_LABEL, "x")];
        Assert.ThrowsAny<Pkcs11Exception>(() => s.SetAttributeValue(new ObjectHandle(1), attrs));
    }

    [Fact]
    public void SetAttributeValue_NullOrEmpty_Throw()
    {
        using var fake = new ObjectFake();
        using var s = fake.CreateSession(SessionId);
        Assert.Throws<ArgumentNullException>(() => s.SetAttributeValue(new ObjectHandle(1), null!));
        Assert.Throws<ArgumentException>(() => s.SetAttributeValue(new ObjectHandle(1), []));
    }

    // === Find pagination ====================================================

    /// <summary>Returns one page per dequeued count; an empty queue yields a zero-length page.</summary>
    private sealed class FindFake : SessionTestModule
    {
        public CKR InitRv = CKR.CKR_OK, FinalRv = CKR.CKR_OK;
        public readonly CKR FindRv = CKR.CKR_OK;
        public readonly Queue<int> Pages = new();
        public int FindCalls { get; private set; }
        public int FinalCalls { get; private set; }

        protected override CKR C_FindObjectsInit(NativeCULong session, CK_ATTRIBUTE[] template) => InitRv;
        protected override CKR C_FindObjectsFinal(NativeCULong session) { FinalCalls++; return FinalRv; }

        protected override CKR C_FindObjects(NativeCULong session, Span<NativeCULong> objects, ref NativeCULong objectCount)
        {
            FindCalls++;
            int n = Pages.Count > 0 ? Pages.Dequeue() : 0;
            for (int i = 0; i < n; i++)
                objects[i] = (NativeCULong)(ulong)(FindCalls * 1000 + i);
            objectCount = (NativeCULong)n;
            return FindRv;
        }
    }

    [Fact]
    public void FindObjects_Ok_ReturnsRequestedPage()
    {
        using var fake = new FindFake();
        fake.Pages.Enqueue(4);
        using var s = fake.CreateSession(SessionId);

        List<ObjectHandle> found = s.FindObjects(5);

        Assert.Equal(4, found.Count);
        Assert.Equal(1000UL, found[0].ObjectId);
    }

    [Fact]
    public void FindAllObjects_PaginatesUntilAnEmptyPage_AndFinalizes()
    {
        // A full page, a short page and an empty one: only the empty page ends the search.
        using var fake = new FindFake();
        fake.Pages.Enqueue(256);
        fake.Pages.Enqueue(3);
        using var s = fake.CreateSession(SessionId);

        List<ObjectHandle> found = s.FindAllObjects([]);

        Assert.Equal(259, found.Count);
        Assert.Equal(3, fake.FindCalls);     // full page, short page, empty page
        Assert.Equal(1, fake.FinalCalls);    // finalized exactly once
        Assert.Equal(1000UL, found[0].ObjectId);
        Assert.Equal(2002UL, found[^1].ObjectId); // 2nd call -> 2000 + index 2
    }

    [Fact]
    public void FindAllObjects_KeepsSearching_AfterAShortPage()
    {
        // PKCS#11 signals the end of a search only by a count of 0, so a module that hands out
        // fewer handles than asked for must still be asked again: stopping at the short page
        // would drop every object after it.
        using var fake = new FindFake();
        fake.Pages.Enqueue(1);
        fake.Pages.Enqueue(1);
        fake.Pages.Enqueue(1);
        using var s = fake.CreateSession(SessionId);

        List<ObjectHandle> found = s.FindAllObjects([]);

        Assert.Equal([1000UL, 2000UL, 3000UL], found.Select(h => h.ObjectId));
        Assert.Equal(4, fake.FindCalls);
        Assert.Equal(1, fake.FinalCalls);
    }

    [Fact]
    public void FindAllObjects_NoMatch_StopsAtTheFirstEmptyPage()
    {
        using var fake = new FindFake();
        using var s = fake.CreateSession(SessionId);

        Assert.Empty(s.FindAllObjects([]));
        Assert.Equal(1, fake.FindCalls);
        Assert.Equal(1, fake.FinalCalls);
    }

    // pkcs11-mock answers every C_FindObjects of a search with the same canned handles and never 0.
    private sealed class RepeatingFindFake : SessionTestModule
    {
        public ulong[] Page = [];
        public int FindCalls { get; private set; }
        public int FinalCalls { get; private set; }

        protected override CKR C_FindObjectsInit(NativeCULong session, CK_ATTRIBUTE[] template) => CKR.CKR_OK;
        protected override CKR C_FindObjectsFinal(NativeCULong session) { FinalCalls++; return CKR.CKR_OK; }

        protected override CKR C_FindObjects(NativeCULong session, Span<NativeCULong> objects, ref NativeCULong objectCount)
        {
            FindCalls++;
            for (int i = 0; i < Page.Length; i++)
                objects[i] = (NativeCULong)Page[i];
            objectCount = (NativeCULong)Page.Length;
            return CKR.CKR_OK;
        }
    }

    [Fact]
    public void FindAllObjects_ModuleRepeatingItsMatches_StopsAtTheFirstPageWithNothingNew()
    {
        using var fake = new RepeatingFindFake { Page = [7, 8] };
        using var s = fake.CreateSession(SessionId);

        List<ObjectHandle> found = s.FindAllObjects([]);

        Assert.Equal([7UL, 8UL], found.Select(h => h.ObjectId));
        Assert.Equal(2, fake.FindCalls);
        Assert.Equal(1, fake.FinalCalls);
    }

    [Fact]
    public void FindAllObjects_KeepsAPageAsTheModuleGaveIt()
    {
        // pkcs11-mock's data-object search returns one handle twice in a page: the page is kept whole, as before.
        using var fake = new RepeatingFindFake { Page = [5, 5] };
        using var s = fake.CreateSession(SessionId);

        Assert.Equal([5UL, 5UL], s.FindAllObjects([]).Select(h => h.ObjectId));
        Assert.Equal(2, fake.FindCalls);
    }

    [Fact]
    public void FindAllObjects_InitError_Throws()
    {
        using var fake = new FindFake { InitRv = CKR.CKR_OPERATION_ACTIVE };
        using var s = fake.CreateSession(SessionId);
        Assert.ThrowsAny<Pkcs11Exception>(() => s.FindAllObjects([]));
    }

    [Fact]
    public void FindObjectsInit_Error_Throws()
    {
        using var fake = new FindFake { InitRv = CKR.CKR_ARGUMENTS_BAD };
        using var s = fake.CreateSession(SessionId);
        Assert.ThrowsAny<Pkcs11Exception>(() => s.FindObjectsInit([]));
    }

    [Fact]
    public void FindObjectsFinal_Error_Throws()
    {
        using var fake = new FindFake { FinalRv = CKR.CKR_OPERATION_NOT_INITIALIZED };
        using var s = fake.CreateSession(SessionId);
        Assert.ThrowsAny<Pkcs11Exception>(() => s.FindObjectsFinal());
    }

    // === GetAttributeValue ==================================================

    private sealed class AttrFake : SessionTestModule
    {
        public CKR Rv = CKR.CKR_OK;
        public bool MarkSensitive; // set the -1 (MaxValue) sentinel so the value cannot be read

        protected override CKR C_GetAttributeValue(NativeCULong session, NativeCULong objectHandle, Span<CK_ATTRIBUTE> template)
        {
            if (MarkSensitive)
                for (int i = 0; i < template.Length; i++)
                    template[i].valueLen = NativeCULong.MaxValue;
            return Rv;
        }
    }

    [Fact]
    public void GetAttributeValue_Empty_Throws()
    {
        using var fake = new AttrFake();
        using var s = fake.CreateSession(SessionId);
        Assert.Throws<ArgumentException>(() => s.GetAttributeValue(new ObjectHandle(1), []));
    }

    [Fact]
    public void GetAttributeValue_SensitiveSentinel_ReturnsCannotBeRead()
    {
        // CKR_ATTRIBUTE_SENSITIVE is non-fatal: the attribute is reported back with the -1 sentinel
        // rather than throwing.
        using var fake = new AttrFake { Rv = CKR.CKR_ATTRIBUTE_SENSITIVE, MarkSensitive = true };
        using var s = fake.CreateSession(SessionId);

        using ReadOnlyDisposableList<ObjectAttribute> result = s.GetAttributeValue(new ObjectHandle(1), [CKA.CKA_VALUE]);

        ObjectAttribute attribute = Assert.Single(result);
        Assert.True(attribute.CannotBeRead);
    }

    [Fact]
    public void GetAttributeValue_FatalError_Throws()
    {
        using var fake = new AttrFake { Rv = CKR.CKR_DEVICE_ERROR };
        using var s = fake.CreateSession(SessionId);
        Assert.ThrowsAny<Pkcs11Exception>(() => s.GetAttributeValue(new ObjectHandle(1), [CKA.CKA_VALUE]));
    }

    /// <summary>Answers every attribute with its own type as the value, so each result can be matched to its request.</summary>
    private sealed class TypeEchoFake : SessionTestModule
    {
        protected override CKR C_GetAttributeValue(NativeCULong session, NativeCULong objectHandle, Span<CK_ATTRIBUTE> template)
        {
            for (int i = 0; i < template.Length; i++)
                AnswerAttribute(ref template[i], BitConverter.GetBytes((ulong)template[i].type));
            return CKR.CKR_OK;
        }
    }

    // 16 attributes are laid out on the stack and 17 on the heap; both must come back whole and in order.
    [Theory]
    [InlineData(1)]
    [InlineData(16)]
    [InlineData(17)]
    [InlineData(40)]
    public void GetAttributeValue_ReturnsEveryAttributeInRequestOrder(int count)
    {
        using var fake = new TypeEchoFake();
        using var s = fake.CreateSession(SessionId);
        CKA[] requested = [.. Enumerable.Range(0, count).Select(i => CKA.CKA_VENDOR_DEFINED + (ulong)i)];

        using ReadOnlyDisposableList<ObjectAttribute> result = s.GetAttributeValue(new ObjectHandle(1), requested);

        Assert.Equal(count, result.Count);
        for (int i = 0; i < count; i++)
        {
            Assert.Equal(requested[i], result[i].Type);
            Assert.Equal(BitConverter.GetBytes((ulong)requested[i]), result[i].GetValueAsByteArray());
        }
        Assert.Equal(2, fake.CallCount("C_GetAttributeValue"));
    }
}
