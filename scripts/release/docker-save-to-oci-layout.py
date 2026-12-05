#!/usr/bin/env python3
"""Normalize a local docker-save test image into an OCI Image Layout."""
import hashlib
import json
import os
import pathlib
import sys
import tarfile

if len(sys.argv) != 3:
    raise SystemExit('usage: docker-save-to-oci-layout.py <docker-save.tar> <output-layout-dir>')
source=pathlib.Path(sys.argv[1])
out=pathlib.Path(sys.argv[2])
if out.is_symlink():
    raise SystemExit('refusing a symlink OCI layout destination')
if out.exists() and any(out.iterdir()):
    raise SystemExit('refusing to overwrite non-empty OCI layout output directory')
out.mkdir(parents=True,exist_ok=True)
(out/'blobs/sha256').mkdir(parents=True,exist_ok=True)

def put_blob(data):
    digest=hashlib.sha256(data).hexdigest()
    path=out/'blobs'/'sha256'/digest
    path.write_bytes(data)
    return 'sha256:'+digest,len(data)

with tarfile.open(source,'r:*') as archive:
    entries={m.name:m for m in archive.getmembers()}
    if 'manifest.json' not in entries: raise SystemExit('docker-save archive missing manifest.json')
    manifests=json.load(archive.extractfile(entries['manifest.json']))
    if len(manifests)!=1: raise SystemExit('expected exactly one saved test image')
    saved=manifests[0]
    config_entry=entries.get(saved.get('Config'))
    if config_entry is None or not config_entry.isfile(): raise SystemExit('saved image config missing or not a regular file')
    config=archive.extractfile(config_entry).read()
    config_digest,config_size=put_blob(config)
    config_obj=json.loads(config)
    layers=[]
    for layer_path in saved.get('Layers',[]):
        member=entries.get(layer_path)
        if member is None or not member.isfile(): raise SystemExit('saved image layer missing or not a regular file')
        raw=archive.extractfile(member).read()
        digest,size=put_blob(raw)
        layers.append({'mediaType':'application/vnd.oci.image.layer.v1.tar','digest':digest,'size':size})
    image_manifest={'schemaVersion':2,'mediaType':'application/vnd.oci.image.manifest.v1+json',
        'config':{'mediaType':'application/vnd.oci.image.config.v1+json','digest':config_digest,'size':config_size},
        'layers':layers}
    manifest_bytes=(json.dumps(image_manifest,separators=(',',':'),sort_keys=True)+'\n').encode()
    manifest_digest,manifest_size=put_blob(manifest_bytes)
    os_name=config_obj.get('os'); architecture=config_obj.get('architecture')
    if not isinstance(os_name,str) or not isinstance(architecture,str): raise SystemExit('saved image config lacks OS/architecture')
    index={'schemaVersion':2,'mediaType':'application/vnd.oci.image.index.v1+json','manifests':[{
        'mediaType':'application/vnd.oci.image.manifest.v1+json','digest':manifest_digest,'size':manifest_size,
        'platform':{'os':os_name,'architecture':architecture}}]}
(out/'oci-layout').write_text('{"imageLayoutVersion":"1.0.0"}\n')
(out/'index.json').write_text(json.dumps(index,sort_keys=True,indent=2)+'\n')
print(json.dumps({'layout':str(out),'manifestDigest':manifest_digest,'configDigest':config_digest,
    'platform':f'{os_name}/{architecture}','layers':len(layers),'identityNote':'locally normalized non-release OCI representation; not a published registry digest'}))
