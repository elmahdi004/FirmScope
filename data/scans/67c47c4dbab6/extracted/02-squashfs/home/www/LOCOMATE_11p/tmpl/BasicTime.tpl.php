<?php /* Smarty version 2.6.18, created on 2009-07-23 11:11:33
         compiled from BasicTime.tpl */ ?>
<?php require_once(SMARTY_CORE_DIR . 'core.load_plugins.php');
smarty_core_load_plugins(array('plugins' => array(array('function', 'input_row', 'BasicTime.tpl', 11, false),)), $this); ?>
	<tr>
		<td>	
			<table class="tableStyle">
				<tr>
					<td colspan="3"><script>tbhdr('Time Settings','timeSettings')</script></td>
				</tr>
				<tr>
					<td class="subSectionBodyDot">&nbsp;</td>
					<td class="spacer100Percent paddingsubSectionBody">
						<table class="tableStyle">
							<?php echo smarty_function_input_row(array('label' => 'Time Zone','id' => 'timeZone','name' => $this->_tpl_vars['parentStr']['timeSettings']['timeZone'],'type' => 'select','options' => $this->_tpl_vars['timeZones'],'selected' => $this->_tpl_vars['data']['timeSettings']['timeZone'],'style' => "width: 240px;"), $this);?>

							<tr>
								<td class="DatablockLabel" >Current Time</td>
								 <td class="DatablockContent"><?php  echo `/usr/local/bin/date.sh `; ?></td>	
							</tr>
<?php if ($this->_tpl_vars['config']['NTP']['status']): ?>
							<?php $this->assign('ntpClientStatus', $this->_tpl_vars['data']['timeSettings']['ntpClientStatus']); ?>
							<?php echo smarty_function_input_row(array('label' => 'GPS Time Synchronization','id' => 'ntpServerRadio','name' => $this->_tpl_vars['parentStr']['timeSettings']['ntpClientStatus'],'type' => 'radio','options' => "1-Enable,0-Disable",'selectCondition' => "==".($this->_tpl_vars['ntpClientStatus']),'onclick' => "toggleNTPServer(this.value);"), $this);?>


							<?php echo smarty_function_input_row(array('label' => "",'name' => $this->_tpl_vars['parentStr']['timeSettings']['ntpAddr'],'type' => 'hidden','value' => $this->_tpl_vars['ntpservername']['value'],'id' => 'hiddenntpservername','disabled' => 'true'), $this);?>

<?php endif; ?>
						</table>
					</td>
					<td class="subSectionBodyDotRight">&nbsp;</td>
				</tr>
				<tr>
					<td colspan="3" class="subSectionBottom">&nbsp;</td>
				</tr>
			</table>
		</td>
	</tr>
