require 'minitest/autorun'
class ConversionError < StandardError; end
class OneSwapHelper; end
require_relative '../hyperv_helper'

class HyperVHelperTest < Minitest::Test
  def eligible
    {
      'State'=>'Off','Generation'=>2,'ProcessorCount'=>4,'MemoryStartupBytes'=>8*1024*1024*1024,
      'DynamicMemoryEnabled'=>false,'Checkpoints'=>[],'AssignableDevices'=>[],
      'TpmEnabled'=>false,'Shielded'=>false,'SecureBoot'=>true,
      'Disks'=>[{'Path'=>'C:\\VMs\\disk.vhdx','ControllerType'=>'SCSI','ControllerNumber'=>0,
                 'ControllerLocation'=>0,'ParentPath'=>'','VirtualSize'=>20*1024*1024*1024,
                 'FileSize'=>1024,'SHA256'=>'a'*64}],
      'NICs'=>[],'VMId'=>'11111111-1111-1111-1111-111111111111'
    }
  end

  def test_rejects_running_vm
    m=eligible; m['State']='Running'
    source=OneSwapHyperV::Source.allocate
    assert_raises(OneSwapHyperV::Error){ source.validate_metadata!(m) }
  end

  def test_rejects_checkpoint_and_vtpm
    source=OneSwapHyperV::Source.allocate
    m=eligible; m['Checkpoints']=[{'Name'=>'cp'}]
    assert_raises(OneSwapHyperV::Error){ source.validate_metadata!(m) }
    m=eligible; m['TpmEnabled']=true
    assert_raises(OneSwapHyperV::Error){ source.validate_metadata!(m) }
  end

  def test_libvirt_xml_keeps_uefi_and_disk_type
    c=OneSwapHyperV::Converter.new({})
    xml=c.libvirt_xml('vm<&', eligible, ['/tmp/disk.vhdx'])
    assert_includes xml, "firmware='efi'"
    assert_includes xml, "type='vhdx'"
    assert_includes xml, 'vm&lt;&amp;'
  end

  class FakeTransport
    def initialize(value); @value = value; end
    def powershell_json(_script, timeout: 300); @value; end
  end

  def inventory_value(overrides = {})
    {
      'SourceVMId'=>'11111111-1111-1111-1111-111111111111','State'=>'Running','Generation'=>2,
      'ProcessorCount'=>2,'MemoryStartupBytes'=>1024,'Disks'=>[{'VirtualSize'=>4096}],
      'TpmEnabled'=>false,'Shielded'=>false,'EncryptStateAndVmMigrationTraffic'=>false,'SecureBoot'=>true,
      'SecureBootTemplate'=>'MicrosoftWindows','CheckpointCount'=>0,'PassthroughCount'=>0,
      'NicsKnown'=>true,'Nics'=>[{'MacAddress'=>'00155D000001','SwitchName'=>'sw','VlanId'=>20}]
    }.merge(overrides)
  end

  def inventory(overrides = {})
    OneSwapHyperV::Source.new(FakeTransport.new(inventory_value(overrides))).inventory('vm')
  end

  # MON C1/C2: undeterminable security facts are omitted (UNKNOWN), never false.
  def test_inventory_omits_undeterminable_security_facts
    inv = inventory('TpmEnabled'=>nil,'Shielded'=>'False','SecureBoot'=>nil,'PassthroughCount'=>nil,
                    'EncryptStateAndVmMigrationTraffic'=>nil)
    %w[vtpm shielded secure_boot passthrough_devices encrypted].each { |key| refute inv.key?(key), key }
  end

  def test_inventory_reports_real_booleans_and_encryption
    inv = inventory
    assert_equal false, inv['vtpm']
    assert_equal false, inv['encrypted']
    assert_equal 0, inv['passthrough_devices']
    assert_equal 20, inv['nics'].first['vlan']
    assert_equal true, inventory('Shielded'=>true)['encrypted']
    assert_equal true, inventory('EncryptStateAndVmMigrationTraffic'=>true)['encrypted']
  end

  def test_inventory_omits_nics_for_trunk_or_unreadable_vlan
    refute inventory('NicsKnown'=>false).key?('nics')
  end
end
