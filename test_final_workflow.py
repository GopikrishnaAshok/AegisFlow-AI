import unittest
from unittest.mock import patch
from incident_delivery import ServiceNow, validated, correlation_id

GOOD = {'final_status':'VALIDATED','validation':{'passed':True,'issues':[]},'catalog':{'http_error':{'status':500}},'analysis':'HTTP 500 supported'}
class FinalWorkflowTests(unittest.TestCase):
    def test_gate(self):
        self.assertTrue(validated(GOOD,True))
        for r,c in [({},True),(GOOD,False),({**GOOD,'catalog':{}},True),({**GOOD,'validation':{'passed':False}},True)]:
            self.assertFalse(validated(r,c))
    def test_create(self):
        calls=[]
        def t(m,p,d):
            calls.append((m,p,d))
            return [] if m=='GET' else {'sys_id':'a'*32,'number':'INC001'}
        sn=ServiceNow('https://example.service-now.com','x','y',t)
        self.assertEqual(sn.deliver('AEGISFLOW-abc','payment',GOOD)['outcome'],'CREATED')
        self.assertNotIn('state',calls[-1][2]);self.assertNotIn('close_code',calls[-1][2])
    def test_update(self):
        calls=[]
        def t(m,p,d):
            calls.append((m,p,d))
            return [{'sys_id':'a'*32,'active':'true','state':'1'}] if m=='GET' else {}
        self.assertEqual(ServiceNow('https://example.service-now.com','x','y',t).deliver('id','payment',GOOD)['outcome'],'UPDATED')
        self.assertEqual(calls[-1][0],'PATCH');self.assertEqual(set(calls[-1][2]),{'work_notes'})
    def test_closed(self):
        calls=[]
        def t(m,p,d):
            calls.append(m);return [{'sys_id':'a'*32,'active':'false','state':'7'}]
        self.assertEqual(ServiceNow('https://example.service-now.com','x','y',t).deliver('id','payment',GOOD)['outcome'],'HUMAN_REVIEW_CLOSED_INCIDENT')
        self.assertEqual(calls,['GET'])
    def test_ambiguous(self):
        sn=ServiceNow('https://example.service-now.com','x','y',lambda *args:[{},{}])
        with self.assertRaises(Exception):sn.deliver('id','payment',GOOD)
    def test_correlation(self):
        p={'account':'123','region':'ap-southeast-2','detail':{'alarmName':'payment'}}
        self.assertEqual(correlation_id(p,'x'),correlation_id(p,'x'))
        self.assertNotEqual(correlation_id(p,'x'),correlation_id({**p,'detail':{'alarmName':'auth'}},'x'))

if __name__=='__main__':unittest.main()
