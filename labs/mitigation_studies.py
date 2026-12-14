"""Run offline with Python 3. No external packages, network traffic or native code."""
import json

def field_checks():
    # Model an eight-byte, length-delimited field in a sixteen-byte record.
    results = []
    for label in ['ABCDEFG', 'ABCDEFGH', 'ABCDEFGHI', 'café123', 'café1234']:
        data = label.encode('utf-8')
        before = b'........GUARD!!!'
        after = before
        accepted = len(data) <= 8
        if accepted:
            after = data + before[len(data):]
        if accepted:
            assert after[:len(data)] == data
        assert len(after) == len(before) and after[8:] == before[8:]
        if not accepted:
            assert after == before
        results.append(dict(label=label, characters=len(label), bytes=len(data),
                            character_rule=len(label)<=8, byte_rule=accepted,
                            field=after[:8].decode('utf-8'), marker=after[8:].decode()))
    assert [r['byte_rule'] for r in results] == [True,True,False,True,False]
    return results

def service_checks():
    # Invented counts of jobs offered to a shared service in one second.
    # A arrives before B. The reserved policy knows each customer's identity.
    rows = []
    for name, a, b in [('ordinary', 4, 4), ('legitimate burst', 12, 4),
                        ('one busy customer', 20, 4)]:
        shared = [min(a, 16), min(b, max(0, 16-a))]
        separate = [min(a, 8), min(b, 8)]
        rows.append(dict(case=name, offered=[a,b], shared=shared, reserved=separate))
    assert rows[0]['shared']==rows[0]['reserved']==[4,4]
    assert rows[1]['shared']==[12,4] and rows[1]['reserved']==[8,4]
    assert rows[2]['shared']==[16,0] and rows[2]['reserved']==[8,4]
    return rows

def ratio_checks():
    results = []
    for overhead in (0, 28):
        query, reply = 28 + overhead, 412 + overhead
        results.append(dict(query=query, reply=reply, ratio=round(reply/query, 2),
                            flagged=reply/query >= 10))
    assert [r['flagged'] for r in results] == [True, False]
    return results

if __name__ == '__main__':
    print(json.dumps({'record':field_checks(),'service':service_checks(),'ratios':ratio_checks()},ensure_ascii=False,indent=2))
